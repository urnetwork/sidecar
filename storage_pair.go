//go:build !ios_extension

// Island pairing (§7.9's pair, unpair and retire rows; §5.8's storage.pairings, storage.pair and storage.unpair;
// owner decision 816's answer 19; D-TEAM-41, D-TEAM-42, D-ACL-29, D-TRUST-13, D-CORE-27): two devices that
// each hold their own island pair, each island admitting the other device with capability bit 5, for reach alone, once
// the person has compared one pairing number (identity_pairing_number.go) on both and confirmed it on both.
//
//	open      OpenIslandPairing, the person's explicit act: pairing stays open Storage.Pairing.PairingOpenTimeout on
//	          the Sidecar's clock, and the island registers evs/store marked island meanwhile (storage_pair_route.go).
//	          The route answers offer, confirm and cancel only meanwhile, and at its end every pairing not yet filed
//	          ends, its held admission dropped
//	offer     StartIslandPairing dials a candidate's evs/store with offer, or accepts the one the peer offered; each
//	          side computes the number from its own key and the key the stream's Hello verified for the other, never
//	          sending it: offered on the side that asked first, incoming on the other until its person accepts, then
//	          confirming on both
//	confirm   ConfirmIslandPairing, the person's confirmed act with presence where a key is live: on a match this
//	          island's SidecarAdmit{bit 5} of the peer is signed and held in memory alone (sidecarHeldAct), and the
//	          peer is told; it is filed only once the peer's request or answer says it confirmed too. A mismatch on
//	          either side cancels both and drops what each holds. A kill before filing leaves nothing here, and what the
//	          peer recorded by this device's word, whose answer never came, is taken back there (storage_pair_unfiled.go)
//	ssh key   the confirm and reach forms and their answers also carry each device's Signed SSH key for the other,
//	          which a Harness attach between the two is held to (storage_pair_ssh.go)
//	unpair    UnpairIsland keeps the Signed SidecarRevoke{unpaired} as pending-unpair/<peer> before it files the
//	          revoke in this island. The same bytes go to the peer once the local entry is durable. The hand-off
//	          retries until acknowledged, including after restart. The receiving side keeps the revocation as
//	          unpaired-by/<peer>, refuses the peer locally at once and files its own revocation at its
//	          person's answer (UnpairIsland on that peer; question storage-plan-unpair-in-turn)
//	retire    a network store (a store indexer's designation) retires every pairing: they list retired and every
//	          pairing call answers STORAGE_REFUSED, as on hosted stores and on a browser's island
//
// A client api lists as tagged is refused, on the side that offers and on the side offered to, and api's word can
// only refuse: unreachable, or silent on it, is a refusal too (question storage-plan-pair-tagged-client).
//
// The engine keeps no pairing on disk: its pairings in flight live in memory, and the paired peers it lists beyond
// them are the bit-5 admissions standing in this island's config. Only an unpairing is kept, the one handed and the
// one taken, since the first's revocation is already filed and the second's refusal must outlive a restart, and a
// pairing that one side never recorded (storage_pair_unfiled.go). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The states storage.pairings lists (§5.8).
const (
	IslandPairingOffered    = "offered"
	IslandPairingIncoming   = "incoming"
	IslandPairingConfirming = "confirming"
	IslandPairingPaired     = "paired"
	IslandPairingEnded      = "ended"
	IslandPairingRetired    = "retired"
)

// The route's forms (STORAGE-814.md section 3: JSON bodies).
const (
	IslandPairingFormOffer   = "offer"
	IslandPairingFormConfirm = "confirm"
	IslandPairingFormCancel  = "cancel"
	IslandPairingFormUnpair  = "unpair"
	IslandPairingFormReach   = "reach"
)

// The states the route answers (§7.9's pair row: the other answers with its own state), and its answers to an
// unpairing it took and to a reach ask.
const (
	IslandPairingAnswerOffered    = "offered"
	IslandPairingAnswerConfirming = "confirming"
	IslandPairingAnswerConfirmed  = "confirmed"
	IslandPairingAnswerCancelled  = "cancelled"
	IslandPairingAnswerUnpaired   = "unpaired"
	IslandPairingAnswerReach      = "reach"
)

// Why the route refused a form.
const (
	// A hosted or network store, a browser's island, a tagged client, or a peer this island does not pair with.
	IslandPairingRefusalRefused = "STORAGE_REFUSED"
	// Pairing is not open on the answering device.
	IslandPairingRefusalClosed = "STORAGE_PAIR_CLOSED"
	// The answering device could not file its admission or keep the unpairing.
	IslandPairingRefusalFailed = "STORAGE_PAIR_FAILED"
)

// The unpairings' prefixes in the core namespace and the version of their storage envelope.
const (
	// this island's signed revocation of a peer, with its local and remote progress
	sidecarPendingUnpairPrefix = "pending-unpair/"
	// a peer's revocation of this device, this island's own waiting for its person's answer
	sidecarUnpairedByPrefix    = "unpaired-by/"
	sidecarUnpairRecordVersion = 1
)

var (
	// A hosted or network store, a browser's island, a tagged client, or an ineligible peer
	// (STORAGE_REFUSED).
	ErrIslandPairingRefused = errors.New("island pairing is refused here")
	// Pairing is not open on this device, or not on the peer's.
	ErrIslandPairingClosed = errors.New("pairing is not open")
	// No pairing with that device is in flight, and this island admits none.
	ErrIslandPairingUnknown = errors.New("no pairing with that device")
	// The person said the numbers differ, or the peer did: cancelled on both (STORAGE_PAIR_MISMATCH).
	ErrIslandPairingMismatch = errors.New("the pairing numbers did not match: the pairing is cancelled on both devices")
	// The peer is not listed online, or its evs/store did not answer (STORAGE_PAIR_OFFLINE).
	ErrIslandPairingOffline = errors.New("the other device is not online for pairing")
	// Both persons confirmed, and this island's signed admission has not landed in its log: nothing here takes it back.
	ErrIslandPairingFiling = errors.New("this device has not recorded the pairing yet: unpair once it is paired, or let it lapse")
)

// A hand-off whose dial proves a different identity key from the peer's verified admission.
var errIslandPairingPeerKey = errors.New("the pairing stream proved a different key than the admission names")

// A signed revoke expired while its original paired admission still stood in the verified local log.
var errIslandPairingUnpairExpired = errors.New("the local unpairing expired before it was filed")

// A pairing error with its reason: one of the sentinels above, why in this code's own words, and the cause, which
// Error leaves out, so what a person is shown never repeats a peer's or a server's text.
type islandPairingError struct {
	sentinel error
	reason   string
	cause    error
}

// The sentinel's text, then the reason.
func (self *islandPairingError) Error() string {
	if self.reason == "" {
		return self.sentinel.Error()
	}
	return self.sentinel.Error() + ": " + self.reason
}

// The sentinel, and the cause where there is one.
func (self *islandPairingError) Unwrap() []error {
	if self.cause == nil {
		return []error{self.sentinel}
	}
	return []error{self.sentinel, self.cause}
}

// sentinel for reason, caused by cause, nil for none.
func islandPairingErr(sentinel error, reason string, cause error) error {
	return &islandPairingError{sentinel: sentinel, reason: reason, cause: cause}
}

// One request of the pairing route, as JSON. It carries no key and no number: each side takes the other's key from
// the stream's verified Hello.
type IslandPairingRequest struct {
	Form string `json:"form"`
	// confirm: the person's answer on the sending device.
	Match bool `json:"match,omitempty"`
	// unpair: the sender's Signed SidecarRevoke{unpaired} of the receiver.
	Revoke []byte `json:"revoke,omitempty"`
	// confirm and reach: the sender's Signed PairedSshKey for the receiver (storage_pair_ssh.go).
	SshKey []byte `json:"ssh_key,omitempty"`
}

// One answer of the pairing route, as JSON.
type IslandPairingAnswer struct {
	// The answering device's own state of the pairing: offered, confirming, confirmed or cancelled; unpaired for an
	// unpairing it took; reach with Reach.
	State string     `json:"state,omitempty"`
	Reach *PairReach `json:"reach,omitempty"`
	// confirmed and reach: the answering device's Signed PairedSshKey for the sender (storage_pair_ssh.go).
	SshKey []byte `json:"ssh_key,omitempty"`
	// Why the route refused: STORAGE_REFUSED, STORAGE_PAIR_CLOSED or STORAGE_PAIR_FAILED.
	Refusal string `json:"refusal,omitempty"`
}

// One pairing as storage.pairings lists it (§5.8; §18.5's SidecarPairing).
type IslandPairing struct {
	PairingId  Id     `json:"pairing_id"`
	PeerId     Id     `json:"sidecar_id"`
	DeviceName string `json:"device_name,omitempty"`
	State      string `json:"state"`
	// The pairing number while confirming, and in storage.pair's own answer once this device offered: 60 digits,
	// which FormatSafetyNumber groups.
	Number string `json:"number,omitempty"`
	// This island's person confirmed a match: its admission of the peer is signed.
	Confirmed bool `json:"confirmed,omitempty"`
	// The peer said it confirmed too.
	PeerConfirmed bool `json:"peer_confirmed,omitempty"`
	// confirming, both persons having confirmed: this island's admission of the peer is signed and has not landed in its
	// log, so the devices are not paired yet. It goes again until it lands, is refused or lapses.
	FilingPending bool `json:"filing_pending,omitempty"`
	// ended: that admission was refused or lapsed before it landed, so the devices never paired here.
	NotFiled bool `json:"not_filed,omitempty"`
	// With NotFiled: the admission that never landed is the peer's of this device, which this island still admits and
	// refuses meanwhile. Pairing again records it anew, and storage.unpair ends this island's side.
	NotFiledByPeer bool `json:"not_filed_by_peer,omitempty"`
	// The peer is the network's mail receiver.
	Receiver bool `json:"receiver,omitempty"`
	// The peer unpaired this device: refused here at once, this island's own revocation waiting for its person's
	// answer (storage.unpair on the peer).
	UnpairedByPeer bool `json:"unpaired_by_peer,omitempty"`
	// This island's unpairing is filed and its hand-off to the peer has not landed yet.
	HandOffPending bool `json:"hand_off_pending,omitempty"`
	// The signed local revoke expired before filing. The person can confirm a new unpairing.
	UnpairNeedsConfirmation bool `json:"unpair_needs_confirmation,omitempty"`
	// When the pairing took its state, in unix milliseconds; 0 for one read from the config alone.
	SinceMs int64 `json:"since_ms,omitempty"`
}

// A device that may be offered a pairing: an online island listener on evs/store other than this device.
type IslandPairingCandidate struct {
	SidecarId  Id     `json:"sidecar_id"`
	DeviceName string `json:"device_name,omitempty"`
	// The client its listing names, which api's tagged word is asked of.
	ClientId Id `json:"client_id"`
	// The SHA-256 of its island's Signed Genesis, under its listing's signed claim: what a dial of it expects.
	StoreGenesis []byte `json:"store_genesis,omitempty"`
	// For an unpair hand-off, the locally verified key hash kept by the peer's admission.
	expectedKeySha256 [bridge.SigningKeyHashSize]byte
	// The engine's network and lifetime. The dial rechecks them before posting.
	networkId Id
	session   context.Context
}

// Whether the stream's key matches the admission, when the exchange requires a known peer.
func (self *IslandPairingCandidate) acceptsKey(peerKey []byte) bool {
	return self.expectedKeySha256 == ([bridge.SigningKeyHashSize]byte{}) ||
		self.expectedKeySha256 == bridge.SigningKeyHash(peerKey)
}

// What storage.pairings answers.
type IslandPairings struct {
	// Pairing is open on this device, until OpenUntilMs in unix milliseconds.
	Open        bool                      `json:"open"`
	OpenUntilMs int64                     `json:"open_until_ms,omitempty"`
	Pairings    []*IslandPairing          `json:"pairings"`
	Candidates  []*IslandPairingCandidate `json:"candidates"`
}

// A paired peer: a standing bit-5 admission in this island.
type PairedPeer struct {
	SidecarId         Id
	IdentityKeySha256 [bridge.SigningKeyHashSize]byte
}

// The peer as the pairing route sees it: its client and sidecar, and the identity key its stream's Hello verified.
type islandPairingPeer struct {
	clientId          Id
	sidecarId         Id
	identityPublicKey []byte
}

// What a post to a peer's pairing route answered, with the client and identity key the dial's Hello verified.
type islandPairingPosted struct {
	answer            *IslandPairingAnswer
	clientId          Id
	identityPublicKey []byte
}

// What this island's config holds of a peer.
type islandPairingAdmission struct {
	// a standing bit-5 admission
	standing bool
	// a revoked row, whatever its capabilities
	revoked bool
	// An explicit unpairing of this identity. Only a fresh two-sided pairing may lift it.
	unpaired bool
	// a standing admission that is not bit 5's: one of this island's own sidecars
	other bool
	// the hash of the identity key the row names
	identityKeySha256 [bridge.SigningKeyHashSize]byte
}

// Whether the verified Hello's key is the one the row names.
func (self islandPairingAdmission) matchesKey(peerKey []byte) bool {
	return self.identityKeySha256 == bridge.SigningKeyHash(peerKey)
}

// A held admission: filed on demand.
type islandPairingHeld interface {
	File(ctx context.Context) error
}

// What the engine runs on: the Sidecar's, or a test's.
type islandPairingDeps struct {
	clock       Clock
	settings    func() *SidecarStoragePairingSettings
	networkId   Id
	journalLock *sync.Mutex
	// this device: its network, sidecar and identity key
	self func() (networkId Id, sidecarId Id, identityPublicKey []byte, err error)
	// nil where current limits and the holder show that this device may pair
	allowed func() error
	// Offline island state can still end a pairing or finish handing off a signed revocation.
	unpairAllowed func() error
	// a network store stands: pairings read retired
	retired func() bool
	// what this island's config holds of peerId
	admission func(peerId Id) islandPairingAdmission
	// whether this island's config has been read, before which admission names nobody; nil says that it has
	configRead func() bool
	// the standing bit-5 admissions of this island
	admitted func() []PairedPeer
	// the peers whose admission by this island is signed and waits to land, each with its identity key; nil for none
	filing func() map[Id][]byte
	// whether the store left devices when it became this island, which find what it says of them by its listing; nil for
	// none
	left func() bool
	// signs this island's SidecarAdmit{bit 5} of the peer, held, after the presence check where a key is live
	hold func(ctx context.Context, peerId Id, peerKey []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (islandPairingHeld, error)
	// signs this island's SidecarRevoke{unpaired} of the peer after the required presence check
	signRevoke func(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error)
	// files the exact signed revoke in the local island's durable log, or confirms the same entry already stands
	applyRevoke func(ctx context.Context, peerId Id, signed []byte) error
	// verifies a peer's Signed SidecarRevoke{unpaired} of this device under the peer's key
	verifyRevoke func(signedBytes []byte, peerId Id, peerKey []byte) error
	// posts one form to the peer's evs/store pairing route; nil where this leg dials none
	post func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error)
	// the online island listeners, this device's own left out by the engine; nil where this leg lists none
	candidates func(ctx context.Context) ([]*IslandPairingCandidate, error)
	// whether api lists clientId as tagged: an error is a refusal (the closed direction)
	tagged func(ctx context.Context, clientId Id) (bool, error)
	// the island's evs/store registration follows wanted: registered while pairing is open or a peer is paired
	listen func(ctx context.Context, wanted bool) error
	// what this device answers a paired peer's reach (storage_pair_reach.go)
	reach func(ctx context.Context, peerId Id) (*PairReach, error)
	// whether peerId is the network's mail receiver; nil reads none as it
	receiver func(ctx context.Context, peerId Id) bool
	// the peer's device name; nil names none
	deviceName func(peerId Id) string
	// keeps, drops and lists unpair journal records under a prefix
	keepUnpair  func(prefix string, peerId Id, signed []byte) error
	dropUnpair  func(prefix string, peerId Id) error
	loadUnpairs func(prefix string) (map[Id][]byte, error)
	// signs this device's SSH key statement for a peer under that identity key, and keeps, drops and reads the peer's
	// own (storage_pair_ssh.go); nil on a leg with no bundled SSH
	signSshKey func(peerId Id, peerKeySha256 [bridge.SigningKeyHashSize]byte) ([]byte, error)
	keepSshKey func(peerId Id, record []byte) error
	dropSshKey func(peerId Id) error
	loadSshKey func(peerId Id) ([]byte, error)
	// a field storage.pairings or the status reads moved
	changed func()
}

// How far the filing of a pairing's admission came.
type islandPairingFiling int

const (
	// not filed yet, or a peer this island admitted before
	islandFilingNone islandPairingFiling = iota
	// its first post runs
	islandFilingPosting
	// signed and kept, its post to go again
	islandFilingPending
	// in this island's log
	islandFilingLanded
	// refused or lapsed: it lands no more
	islandFilingDropped
)

// One pairing in flight or ended.
type islandPairingEntry struct {
	pairingId Id
	peerId    Id
	clientId  Id
	peerKey   []byte
	// the peer's island's Genesis digest, which a dial of it expects
	storeGenesis []byte
	state        string
	number       string
	// this device's person asked for the pairing: it offered it or accepted it
	asked bool
	// api's tagged word was asked of the peer's client and it is not tagged
	untagged      bool
	confirmed     bool
	peerConfirmed bool
	held          islandPairingHeld
	// how far this island's admission of the peer came, once both persons confirmed
	filing islandPairingFiling
	// paired here, and the peer offered again since: its new run goes on until it confirms or cancels, or the window
	// closes. A peer whose own admission never landed does so while its word of that is on its way (serveUnfiled)
	peerRuns bool
	// the peer's SSH key statement its confirmation brought, kept once the pairing is filed
	peerSshKey []byte
	since      time.Time
	endedAt    time.Time
	// the peer's revocation of this device, this island's own waiting for the person
	unpairedByPeer []byte
	// this island's own revocation and its durable progress
	unpair *islandPairingUnpair
}

// Whether this island's admission of the peer landed or may still land, which no window's close, cancel or mismatch
// takes back.
func (self *islandPairingEntry) filed() bool {
	return self.state == IslandPairingPaired ||
		self.state == IslandPairingConfirming && islandFilingPosting <= self.filing && self.filing <= islandFilingLanded
}

// Whether the pairing ended since this island's admission of the peer never landed, with nothing else to say of it.
func (self *islandPairingEntry) notFiled() bool {
	return self.state == IslandPairingEnded && self.filing == islandFilingDropped && self.unpair == nil && self.unpairedByPeer == nil
}

// The engine (see the file's comment).
type islandPairingEngine struct {
	deps islandPairingDeps

	stateLock sync.Mutex
	openUntil time.Time
	stopClose func() bool
	entries   map[Id]*islandPairingEntry
	// peers refused locally at once: they unpaired this device, or this island unpaired them
	refused    map[Id]bool
	resumed    bool
	handingOff map[Id]bool
	unpairing  map[Id]bool
	// the pairings one side never recorded, and the peers a worker tells of it (storage_pair_unfiled.go)
	unfiled map[Id]islandPairingUnfiled
	telling map[Id]bool
	// the post of such a word that is under way, which this device's confirm of a new run ends
	unfiledPosts map[Id]*islandUnfiledPost
	// each paired peer's SSH key statement, nil for one read and absent
	sshKeys map[Id]*pairedSshRecord
	// the last reach answer each paired peer gave this device, in memory alone
	reaches map[Id]*PairReach
	ctx     context.Context
	cancel  context.CancelFunc

	// held over each reading of whether to be listed and the listing after it
	listenLock sync.Mutex
}

// An engine on deps, nothing open and nothing in flight.
func newIslandPairingEngine(deps islandPairingDeps) *islandPairingEngine {
	ctx, cancel := context.WithCancel(context.Background())
	if deps.journalLock == nil {
		deps.journalLock = &sync.Mutex{}
	}
	return &islandPairingEngine{
		deps:         deps,
		entries:      map[Id]*islandPairingEntry{},
		refused:      map[Id]bool{},
		handingOff:   map[Id]bool{},
		unpairing:    map[Id]bool{},
		unfiled:      map[Id]islandPairingUnfiled{},
		telling:      map[Id]bool{},
		unfiledPosts: map[Id]*islandUnfiledPost{},
		ctx:          ctx,
		cancel:       cancel,
	}
}

// Ends every hand-off retry and the window's timer. What it held in memory is gone with it; a kept unpairing is read
// again at the next start.
func (self *islandPairingEngine) close() {
	self.cancel()
	self.stateLock.Lock()
	stop := self.stopClose
	self.stopClose = nil
	self.stateLock.Unlock()
	if stop != nil {
		stop()
	}
}

// The pairing settings, each zero taking its default.
func (self *islandPairingEngine) settings() *SidecarStoragePairingSettings {
	settings := &SidecarStoragePairingSettings{}
	if self.deps.settings != nil {
		if configured := self.deps.settings(); configured != nil {
			*settings = *configured
		}
	}
	defaults := DefaultSidecarStorageSettings().Pairing
	if settings.PairingOpenTimeout <= 0 {
		settings.PairingOpenTimeout = defaults.PairingOpenTimeout
	}
	if settings.EndedRetention <= 0 {
		settings.EndedRetention = defaults.EndedRetention
	}
	if settings.UnpairRetryInterval <= 0 {
		settings.UnpairRetryInterval = defaults.UnpairRetryInterval
	}
	if settings.PairedSshKeyMaxAge <= 0 {
		settings.PairedSshKeyMaxAge = defaults.PairedSshKeyMaxAge
	}
	if settings.PairedSshKeyKeepInterval <= 0 {
		settings.PairedSshKeyKeepInterval = defaults.PairedSshKeyKeepInterval
	}
	if settings.PairedIssuedSkew <= 0 {
		settings.PairedIssuedSkew = defaults.PairedIssuedSkew
	}
	return settings
}

// Tells the Sidecar a field its status or its list reads moved.
func (self *islandPairingEngine) changed() {
	if self.deps.changed != nil {
		self.deps.changed()
	}
}

// Whether pairing is open now, closing it first where its window ended: every unfiled pairing ends with it.
func (self *islandPairingEngine) openWithLock(now time.Time) bool {
	if self.openUntil.IsZero() {
		return false
	}
	if clockBeforeEnd(now, self.openUntil) {
		return true
	}
	self.openUntil = time.Time{}
	for _, entry := range self.entries {
		entry.peerRuns = false
		if !entry.filed() && entry.state != IslandPairingEnded {
			self.endWithLock(entry, now)
		}
	}
	return false
}

// Ends entry, dropping what it holds.
func (self *islandPairingEngine) endWithLock(entry *islandPairingEntry, now time.Time) {
	entry.state = IslandPairingEnded
	entry.held = nil
	entry.number = ""
	entry.asked = false
	entry.confirmed = false
	entry.peerConfirmed = false
	entry.endedAt = now
	entry.since = now
	// the peer may have recorded its side by this device's word, whose answer never came
	self.startTellingWithLock(entry.peerId)
}

// The person's refusal of an act that is not theirs (D-CORE-27): never MCP, a hook or an unconfirmed call.
func islandPairingOriginCheck(origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	return nil
}

// nil where this device may pair.
func (self *islandPairingEngine) allowed() error {
	if self.ctx.Err() != nil || self.deps.allowed == nil {
		return ErrIslandPairingRefused
	}
	return self.deps.allowed()
}

// A retained island may list and revoke existing pairings before a new limits answer arrives.
func (self *islandPairingEngine) mayUnpair() error {
	if self.ctx.Err() != nil || self.deps.unpairAllowed == nil {
		return self.allowed()
	}
	return self.deps.unpairAllowed()
}

// What this island's config holds of peerId: nothing where no reader is set.
func (self *islandPairingEngine) admission(peerId Id) islandPairingAdmission {
	if self.deps.admission == nil {
		return islandPairingAdmission{}
	}
	return self.deps.admission(peerId)
}

// Whether the island should be listed on evs/store now: while pairing is open, a peer is paired, a hand-off waits, or a
// peer is to hear that this island never recorded their pairing.
func (self *islandPairingEngine) listenWanted() bool {
	self.stateLock.Lock()
	wanted := self.openWithLock(self.deps.clock.Now()) || 0 < len(self.handingOff)
	if !wanted {
		for _, entry := range self.entries {
			if entry.filed() {
				wanted = true
			}
		}
		for _, unfiled := range self.unfiled {
			// a peer that unpaired this device before it could hear hands that over here
			wanted = wanted || unfiled.untold()
		}
	}
	self.stateLock.Unlock()
	if !wanted && self.deps.admitted != nil {
		wanted = 0 < len(self.deps.admitted())
	}
	if !wanted && self.deps.left != nil {
		wanted = self.deps.left()
	}
	return wanted
}

// Resumes kept hand-offs and reconciles the island's evs/store listing. An error is the registration's.
func (self *islandPairingEngine) syncListen() error {
	if self.deps.listen == nil || self.ctx.Err() != nil {
		return nil
	}
	if self.mayUnpair() != nil {
		return self.deps.listen(self.ctx, false)
	}
	if err := self.resume(); err != nil {
		return err
	}
	// one at a time, so that what an earlier call read never undoes a later one's listing
	self.listenLock.Lock()
	defer self.listenLock.Unlock()
	return self.deps.listen(self.ctx, self.listenWanted())
}

// Opens pairing on this device for the window (the person's explicit act), registering evs/store marked island.
func (self *islandPairingEngine) open(origin SidecarActOrigin) (time.Time, error) {
	if err := islandPairingOriginCheck(origin); err != nil {
		return time.Time{}, err
	}
	if err := self.allowed(); err != nil {
		return time.Time{}, err
	}
	if err := self.resume(); err != nil {
		return time.Time{}, err
	}
	timeout := self.settings().PairingOpenTimeout
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	self.openWithLock(now)
	self.openUntil = now.Add(timeout)
	until := self.openUntil
	stop := self.stopClose
	// at the window's end the unfiled pairings end, and the island's listing follows
	self.stopClose = self.deps.clock.AfterFunc(timeout, func() {
		self.stateLock.Lock()
		self.openWithLock(self.deps.clock.Now())
		self.stateLock.Unlock()
		self.windowEnded()
	})
	self.stateLock.Unlock()
	if stop != nil {
		stop()
	}
	if err := self.syncListen(); err != nil {
		self.stateLock.Lock()
		self.openUntil = time.Time{}
		self.stateLock.Unlock()
		return time.Time{}, islandPairingErr(ErrIslandPairingOffline, "this device could not list itself for pairing", err)
	}
	self.changed()
	return until, nil
}

// Has the island's listing and the storage status follow a window that ended.
func (self *islandPairingEngine) windowEnded() {
	self.syncListen()
	self.changed()
}

// Reads the clock again after a sleep or a clock step: a window that ended while its timer stood still is followed now,
// once, rather than when the timer runs out, which is later by what the device had slept. The listing asks the platform,
// so it is made on a goroutine of its own and the check never blocks.
func (self *islandPairingEngine) checkClock() {
	self.stateLock.Lock()
	stop := self.stopClose
	if stop != nil {
		if self.openWithLock(self.deps.clock.Now()) {
			stop = nil
		} else {
			self.stopClose = nil
		}
	}
	self.stateLock.Unlock()
	// a timer that ran, or runs now, follows the end itself
	if stop != nil && stop() {
		go self.windowEnded()
	}
}

// Whether pairing is open now.
func (self *islandPairingEngine) isOpen() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.openWithLock(self.deps.clock.Now())
}

// The pairing number over this device's identity key hash and the hash of the peer's verified key.
func (self *islandPairingEngine) number(peerKey []byte) (string, error) {
	networkId, _, key, err := self.deps.self()
	if err != nil {
		return "", err
	}
	if !isSigningKeyLength(key) || !isSigningKeyLength(peerKey) {
		return "", ErrSidecarPairingNumber
	}
	return PairingNumber(networkId, bridge.SigningKeyHash(key), bridge.SigningKeyHash(peerKey))
}

// The online island listener of peerId, ErrIslandPairingOffline for none.
func (self *islandPairingEngine) candidate(ctx context.Context, peerId Id) (*IslandPairingCandidate, error) {
	if self.deps.candidates == nil {
		return nil, ErrIslandPairingOffline
	}
	candidates, err := self.deps.candidates(ctx)
	if err != nil {
		return nil, islandPairingErr(ErrIslandPairingOffline, "", err)
	}
	for _, candidate := range candidates {
		if candidate != nil && candidate.SidecarId == peerId {
			return candidate, nil
		}
	}
	return nil, ErrIslandPairingOffline
}

// One form to candidate's pairing route: its answer, and the client and key the dial's Hello verified.
func (self *islandPairingEngine) post(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
	if self.deps.post == nil {
		return nil, ErrIslandPairingOffline
	}
	if self.ctx.Err() != nil {
		return nil, ErrIslandPairingOffline
	}
	target := *candidate
	target.networkId = self.deps.networkId
	target.session = self.ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(self.ctx, cancel)()
	posted, err := self.deps.post(ctx, &target, request)
	if err != nil {
		return nil, islandPairingErr(ErrIslandPairingOffline, "", err)
	}
	if posted == nil || posted.answer == nil || len(posted.identityPublicKey) == 0 {
		return nil, ErrIslandPairingOffline
	}
	if !candidate.acceptsKey(posted.identityPublicKey) {
		return nil, islandPairingErr(ErrIslandPairingOffline, "", errIslandPairingPeerKey)
	}
	return posted, nil
}

// Whether api's word lets the client pair: an error or a tagged client is a refusal.
func (self *islandPairingEngine) checkUntagged(ctx context.Context, clientId Id) error {
	if self.deps.tagged == nil {
		return islandPairingErr(ErrIslandPairingRefused, "api's word on the other device's client could not be asked", nil)
	}
	tagged, err := self.deps.tagged(ctx, clientId)
	if err != nil {
		return islandPairingErr(ErrIslandPairingRefused, "api's word on the other device's client could not be asked", err)
	}
	if tagged {
		return islandPairingErr(ErrIslandPairingRefused, "api lists the other device's client as tagged", nil)
	}
	return nil
}

// A nil key at the initial offer defers the match until the peer's verified Hello. An unpaired
// tombstone never counts as standing and the new pairing still requires both confirmations.
func islandPairingAdmissionCheck(admission islandPairingAdmission, peerKey []byte) error {
	switch {
	case admission.revoked && !admission.unpaired:
		return islandPairingErr(ErrIslandPairingRefused, "this island revoked that device", nil)
	case admission.other:
		return islandPairingErr(ErrIslandPairingRefused, "that device is one of this island's own", nil)
	case (admission.standing || admission.unpaired) && peerKey != nil && !admission.matchesKey(peerKey):
		return islandPairingErr(ErrIslandPairingRefused, "this island admits that device under another key", nil)
	}
	return nil
}

// A new comparison cannot take over a pending unpairing. A receipt or local refusal survives
// through the durable hand-off and the verified local revoke.
func (self *islandPairingEngine) pairingBlockedWithLock(peerId Id, admission islandPairingAdmission) bool {
	entry := self.entries[peerId]
	return self.unpairing[peerId] || self.handingOff[peerId] || (self.refused[peerId] && !admission.unpaired) ||
		(entry != nil && (entry.unpair != nil || entry.unpairedByPeer != nil))
}

// Offers a pairing to peerId, or accepts the one it offered, while pairing is open here.
func (self *islandPairingEngine) start(ctx context.Context, peerId Id, origin SidecarActOrigin) (*IslandPairing, error) {
	if err := islandPairingOriginCheck(origin); err != nil {
		return nil, err
	}
	if err := self.allowed(); err != nil {
		return nil, err
	}
	if err := self.resume(); err != nil {
		return nil, err
	}
	if !self.isOpen() {
		return nil, ErrIslandPairingClosed
	}
	_, thisId, _, err := self.deps.self()
	if err != nil {
		return nil, err
	}
	if peerId == thisId {
		return nil, ErrIslandPairingUnknown
	}
	admission := self.admission(peerId)
	if err := islandPairingAdmissionCheck(admission, nil); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	blocked := self.pairingBlockedWithLock(peerId, admission)
	entry := self.entries[peerId]
	filing := entry != nil && entry.state != IslandPairingPaired && entry.filed()
	self.stateLock.Unlock()
	if blocked {
		return nil, ErrIslandPairingRefused
	}
	if filing {
		// both persons confirmed: nothing is left to offer or to compare
		return self.listed(ctx, peerId), nil
	}
	candidate, err := self.candidate(ctx, peerId)
	if err != nil {
		return nil, err
	}
	// api's word before anything is offered: it can only refuse
	if err := self.checkUntagged(ctx, candidate.ClientId); err != nil {
		return nil, err
	}
	posted, err := self.post(ctx, candidate, &IslandPairingRequest{Form: IslandPairingFormOffer})
	if err != nil {
		return nil, err
	}
	if err := islandPairingAnswerError(posted.answer); err != nil {
		return nil, err
	}
	refuse := func(err error) (*IslandPairing, error) {
		// what the peer took of the offer ends with it
		self.post(ctx, candidate, &IslandPairingRequest{Form: IslandPairingFormCancel})
		return nil, err
	}
	if posted.clientId != candidate.ClientId {
		return refuse(islandPairingErr(ErrIslandPairingRefused, "another client answered than the one listed", nil))
	}
	if err := islandPairingAdmissionCheck(admission, posted.identityPublicKey); err != nil {
		return refuse(err)
	}
	number, err := self.number(posted.identityPublicKey)
	if err != nil {
		return refuse(err)
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if !self.openWithLock(now) {
		self.stateLock.Unlock()
		return refuse(ErrIslandPairingClosed)
	}
	if self.pairingBlockedWithLock(peerId, admission) {
		self.stateLock.Unlock()
		return refuse(ErrIslandPairingRefused)
	}
	entry = self.entries[peerId]
	if entry == nil || entry.state == IslandPairingEnded || entry.state == IslandPairingPaired || !bytes.Equal(entry.peerKey, posted.identityPublicKey) {
		kept := entry
		entry = &islandPairingEntry{pairingId: NewId(), peerId: peerId}
		if kept != nil {
			// what the peer handed, or this island still owes it, outlives the pairing's new run
			entry.unpairedByPeer, entry.unpair = kept.unpairedByPeer, kept.unpair
		}
		self.entries[peerId] = entry
	}
	// the peer offered first: this is the acceptance, whatever its answer raced with
	accepting := entry.state == IslandPairingIncoming || entry.state == IslandPairingConfirming
	entry.clientId = posted.clientId
	entry.peerKey = bytes.Clone(posted.identityPublicKey)
	entry.storeGenesis = bytes.Clone(candidate.StoreGenesis)
	entry.number = number
	entry.asked = true
	entry.untagged = true
	entry.since = now
	switch {
	case posted.answer.State == IslandPairingAnswerConfirmed:
		// the peer's admission of this device stands, or its person has confirmed: this side still compares
		entry.state = IslandPairingConfirming
		entry.peerConfirmed = true
	case posted.answer.State == IslandPairingAnswerConfirming || accepting:
		entry.state = IslandPairingConfirming
	default:
		entry.state = IslandPairingOffered
	}
	if admission.standing {
		// this island admits the peer already, under this key: nothing more to sign here
		entry.confirmed = true
	}
	listed := self.listedWithLock(entry, true)
	self.stateLock.Unlock()
	self.describe(ctx, listed)
	self.changed()
	return listed, nil
}

// An answer's refusal as an error.
func islandPairingAnswerError(answer *IslandPairingAnswer) error {
	if answer == nil {
		return ErrIslandPairingOffline
	}
	switch answer.Refusal {
	case "":
		return nil
	case IslandPairingRefusalRefused:
		return islandPairingErr(ErrIslandPairingRefused, "the other device refused", nil)
	case IslandPairingRefusalClosed:
		return islandPairingErr(ErrIslandPairingClosed, "not on the other device: open it there first", nil)
	}
	return islandPairingErr(ErrIslandPairingOffline, "the other device answered "+islandPairingCodeText(answer.Refusal), nil)
}

// A refusal code as an error names it: letters, digits and _ alone, so nothing else of a peer's text is repeated.
func islandPairingCodeText(code string) string {
	if 64 < len(code) {
		code = code[:64]
	}
	return strings.Map(func(r rune) rune {
		if ('A' <= r && r <= 'Z') || ('a' <= r && r <= 'z') || ('0' <= r && r <= '9') || r == '_' {
			return r
		}
		return -1
	}, code)
}

// The listing a later form dials the entry's peer by.
func (self *islandPairingEntry) candidate() *IslandPairingCandidate {
	return &IslandPairingCandidate{SidecarId: self.peerId, ClientId: self.clientId, StoreGenesis: bytes.Clone(self.storeGenesis)}
}

// Where a later form to the entry's peer goes: the listing it was offered by, or today's where it was offered to and
// never dialed.
func (self *islandPairingEngine) candidateOf(ctx context.Context, entry *islandPairingEntry) (*IslandPairingCandidate, error) {
	self.stateLock.Lock()
	candidate := entry.candidate()
	self.stateLock.Unlock()
	if 0 < len(candidate.StoreGenesis) {
		return candidate, nil
	}
	return self.candidate(ctx, candidate.SidecarId)
}

// The person's answer on this device: match signs and holds this island's admission and tells the peer, filing it
// once the peer says it confirmed too; a mismatch cancels both.
func (self *islandPairingEngine) confirm(ctx context.Context, peerId Id, match bool, origin SidecarActOrigin, check SidecarPresenceCheck) (*IslandPairing, error) {
	if err := islandPairingOriginCheck(origin); err != nil {
		return nil, err
	}
	if err := self.allowed(); err != nil {
		return nil, err
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	open := self.openWithLock(now)
	entry := self.entries[peerId]
	// an incoming offer is accepted first, so its number was shown here
	usable := entry != nil && entry.asked && (entry.state == IslandPairingConfirming || entry.state == IslandPairingOffered)
	filing := usable && entry.filed()
	var peerKey []byte
	alreadyConfirmed := false
	if usable {
		peerKey = bytes.Clone(entry.peerKey)
		alreadyConfirmed = entry.confirmed
	}
	self.stateLock.Unlock()
	if filing {
		if !match {
			return nil, ErrIslandPairingFiling
		}
		return self.listed(ctx, peerId), nil
	}
	if !open {
		return nil, ErrIslandPairingClosed
	}
	if !usable {
		return nil, ErrIslandPairingUnknown
	}
	candidate, err := self.candidateOf(ctx, entry)
	if !match {
		self.cancelEntry(entry)
		if err == nil {
			// the peer's person sees it cancelled; one that does not hear ends at its window's close anyway
			self.post(ctx, candidate, &IslandPairingRequest{Form: IslandPairingFormCancel})
		}
		return nil, ErrIslandPairingMismatch
	}
	if err != nil {
		return nil, err
	}
	if !alreadyConfirmed {
		admission := self.admission(peerId)
		if err := islandPairingAdmissionCheck(admission, peerKey); err != nil {
			self.cancelEntry(entry)
			self.post(ctx, candidate, &IslandPairingRequest{Form: IslandPairingFormCancel})
			return nil, err
		}
		var held islandPairingHeld
		if !admission.standing {
			if self.deps.hold == nil {
				return nil, ErrSidecarActNoAuthority
			}
			held, err = self.deps.hold(ctx, peerId, peerKey, origin, check)
			if err != nil {
				return nil, err
			}
		}
		self.stateLock.Lock()
		if self.entries[peerId] != entry || entry.state == IslandPairingEnded || entry.state == IslandPairingPaired || !bytes.Equal(entry.peerKey, peerKey) {
			// cancelled, closed or run again while the person was asked: what was signed is dropped unfiled
			self.stateLock.Unlock()
			return nil, ErrIslandPairingUnknown
		}
		entry.held = held
		entry.confirmed = true
		entry.since = self.deps.clock.Now()
		self.stateLock.Unlock()
		self.changed()
	}
	// The holder or the enrollment may have changed during the presence check. Do not send
	// the peer a confirmation that it can use to file its own admission in that case.
	if err := self.allowed(); err != nil {
		self.cancelEntry(entry)
		return nil, err
	}
	if err := self.keepConfirming(ctx, peerId, bridge.SigningKeyHash(peerKey)); err != nil {
		// the peer is told nothing that could not be taken back there: a second confirm goes on
		return self.listed(ctx, peerId), err
	}
	// nothing is filed here before the peer's answer says it confirmed: a second confirm posts again
	posted, err := self.post(ctx, candidate, &IslandPairingRequest{
		Form: IslandPairingFormConfirm, Match: true, SshKey: self.ownSshKey(peerId, bridge.SigningKeyHash(peerKey)),
	})
	if err != nil {
		// held still: the peer's own confirm files it, a second confirm here posts again, or the window's close drops it
		return self.listed(ctx, peerId), err
	}
	if !bytes.Equal(posted.identityPublicKey, peerKey) {
		// another key answered than the one compared: nothing is filed
		self.cancelEntry(entry)
		return nil, ErrIslandPairingMismatch
	}
	if err := islandPairingAnswerError(posted.answer); err != nil {
		self.cancelEntry(entry)
		return nil, err
	}
	switch posted.answer.State {
	case IslandPairingAnswerConfirmed:
		self.stateLock.Lock()
		if entry.state != IslandPairingEnded {
			entry.peerConfirmed = true
			entry.peerSshKey = bytes.Clone(posted.answer.SshKey)
		}
		self.stateLock.Unlock()
		if err := self.fileEntry(ctx, entry); err != nil {
			return nil, err
		}
	case IslandPairingAnswerConfirming:
		self.dropConfirming(peerId)
	case IslandPairingAnswerCancelled:
		self.cancelEntry(entry)
		return nil, ErrIslandPairingMismatch
	}
	return self.listed(ctx, peerId), nil
}

// Ends entry where its admission is not filed, dropping what it holds.
func (self *islandPairingEngine) cancelEntry(entry *islandPairingEntry) {
	self.stateLock.Lock()
	if !entry.filed() {
		self.endWithLock(entry, self.deps.clock.Now())
	}
	self.stateLock.Unlock()
	self.changed()
}

// Files entry's held admission, once both persons confirmed: paired once it landed in this island's log. One whose post
// did not get its answer waits, listed so, until admissionPosted says how it ended. An admission the log refuses ends the
// pairing.
func (self *islandPairingEngine) fileEntry(ctx context.Context, entry *islandPairingEntry) error {
	if err := self.allowed(); err != nil {
		self.cancelEntry(entry)
		return err
	}
	self.stateLock.Lock()
	if entry.filed() {
		self.stateLock.Unlock()
		return nil
	}
	if entry.state == IslandPairingEnded || !entry.confirmed || !entry.peerConfirmed {
		self.stateLock.Unlock()
		return ErrIslandPairingUnknown
	}
	held, peerKeySha256 := entry.held, bridge.SigningKeyHash(entry.peerKey)
	entry.held = nil
	if held != nil {
		entry.state = IslandPairingConfirming
		entry.filing = islandFilingPosting
		entry.number = ""
	}
	self.stateLock.Unlock()
	if held != nil {
		if err := held.File(ctx); err != nil {
			pending := errors.Is(err, ErrSidecarActPending)
			// admissionPosted may have ended it already: one that landed stands, whatever its caller saw
			self.stateLock.Lock()
			landed := entry.filing == islandFilingLanded
			switch {
			case landed:
			case !pending:
				entry.filing = islandFilingDropped
			case entry.filing == islandFilingPosting:
				entry.filing = islandFilingPending
				entry.since = self.deps.clock.Now()
			}
			self.stateLock.Unlock()
			if !landed && pending {
				self.changed()
				return nil
			}
			if !landed {
				self.noteUnfiled(entry.peerId, peerKeySha256)
				self.cancelEntry(entry)
				return err
			}
		}
	}
	self.pairEntry(entry, held != nil)
	return nil
}

// entry is paired: its admission landed now, where filed, or stood before.
func (self *islandPairingEngine) pairEntry(entry *islandPairingEntry, filed bool) {
	self.stateLock.Lock()
	pairs := entry.state != IslandPairingEnded && self.entries[entry.peerId] == entry
	if pairs {
		if filed && entry.unpair == nil && entry.unpairedByPeer == nil {
			delete(self.refused, entry.peerId)
		}
		entry.state = IslandPairingPaired
		entry.number = ""
		entry.since = self.deps.clock.Now()
	}
	peerKeySha256, peerSshKey := bridge.SigningKeyHash(entry.peerKey), entry.peerSshKey
	entry.peerSshKey = nil
	self.stateLock.Unlock()
	if pairs {
		// both persons confirmed anew, which stands in place of what one side never recorded
		self.setUnfiled(entry.peerId, nil)
	}
	self.takeSshKey(entry.peerId, peerKeySha256, peerSshKey, true)
	self.changed()
}

// How the signed admission of peerId ended: landed in this island's log, or refused or lapsed and dropped, which takes
// the pairing back and says so, to this device's person and to the peer, which may have recorded its own side
// (storage_pair_unfiled.go). One dropped in a later run of the device, which holds no entry of it, is told all the same.
func (self *islandPairingEngine) admissionPosted(peerId Id, landed bool) {
	self.stateLock.Lock()
	entry := self.entries[peerId]
	pair := false
	switch {
	case entry == nil:
		if !landed {
			self.unfiledEntryWithLock(peerId)
		}
	case !entry.filed() || entry.state == IslandPairingPaired:
		// another run of the pairing, which its own admission decides
	case landed:
		// while the first post runs, its caller goes on once this device read the entry
		pair = entry.filing == islandFilingPending
		entry.filing = islandFilingLanded
	default:
		entry.filing = islandFilingDropped
		self.endWithLock(entry, self.deps.clock.Now())
	}
	self.stateLock.Unlock()
	if landed {
		self.setUnfiled(peerId, nil)
	} else {
		// what the peer stated for a pairing that waited goes with it
		self.forgetStated(peerId)
		self.startTelling(peerId)
	}
	if pair {
		self.pairEntry(entry, true)
		return
	}
	self.changed()
}

// A local unpairing journal record. Each phase describes the same signed bytes.
type islandPairingUnpair struct {
	signed []byte
	flags  byte
}

const (
	islandUnpairInTurn byte = 1 << iota
	islandUnpairApplied
	islandUnpairAcknowledged
	islandUnpairNeedsConfirmation
)

// The journal payload. Zero is an invalid first tag of a marshalled Signed message, so older payloads can still
// be recognized and replayed from their initial phase.
func (self islandPairingUnpair) encode() []byte {
	return append([]byte{0, self.flags}, self.signed...)
}

// Reads an unpair journal payload, including older records that contain only Signed bytes.
func decodeIslandPairingUnpair(record []byte) (islandPairingUnpair, error) {
	if len(record) > 0 && record[0] != 0 {
		return islandPairingUnpair{signed: bytes.Clone(record)}, nil
	}
	const knownFlags = islandUnpairInTurn | islandUnpairApplied | islandUnpairAcknowledged | islandUnpairNeedsConfirmation
	if len(record) <= 2 || record[1]&^knownFlags != 0 ||
		(record[1]&islandUnpairAcknowledged != 0 && record[1]&islandUnpairApplied == 0) ||
		(record[1]&islandUnpairNeedsConfirmation != 0 && record[1]&islandUnpairApplied != 0) {
		return islandPairingUnpair{}, fmt.Errorf("%w: an unpair journal record", ErrSidecarStoreFailed)
	}
	return islandPairingUnpair{signed: bytes.Clone(record[2:]), flags: record[1]}, nil
}

// Saves the exact local revoke before it can be filed or handed to the peer.
func (self *islandPairingEngine) keepLocalUnpair(peerId Id, pending islandPairingUnpair) error {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	if self.ctx.Err() != nil {
		return self.ctx.Err()
	}
	if self.deps.keepUnpair == nil {
		return ErrSidecarStoreFailed
	}
	if err := self.deps.keepUnpair(sidecarPendingUnpairPrefix, peerId, pending.encode()); err != nil {
		return err
	}
	self.stateLock.Lock()
	if entry := self.entries[peerId]; entry != nil && entry.unpair != nil && bytes.Equal(entry.unpair.signed, pending.signed) {
		entry.unpair.flags = pending.flags
	}
	self.stateLock.Unlock()
	return nil
}

// Starts the person's own revocation of peerId, or cancels a pairing that has not landed.
func (self *islandPairingEngine) unpair(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if err := islandPairingOriginCheck(origin); err != nil {
		return err
	}
	if err := self.mayUnpair(); err != nil {
		return err
	}
	if err := self.resume(); err != nil {
		return err
	}
	admission := self.admission(peerId)
	self.stateLock.Lock()
	entry := self.entries[peerId]
	if entry != nil && entry.unpair != nil && entry.unpair.flags&islandUnpairNeedsConfirmation == 0 {
		self.stateLock.Unlock()
		return nil
	}
	if self.unpairing[peerId] || self.handingOff[peerId] {
		self.stateLock.Unlock()
		return ErrSidecarActState
	}
	if entry != nil && entry.state != IslandPairingPaired && entry.filed() {
		self.stateLock.Unlock()
		return ErrIslandPairingFiling
	}
	if entry != nil && !admission.standing && entry.notFiled() {
		// the person read that it never paired
		delete(self.entries, peerId)
		self.stateLock.Unlock()
		if err := self.markUnfiled(peerId, islandUnfiledRead); err != nil {
			return err
		}
		self.changed()
		return nil
	}
	inFlight := entry != nil && entry.state != IslandPairingPaired && entry.state != IslandPairingEnded
	self.unpairing[peerId] = true
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		delete(self.unpairing, peerId)
		self.stateLock.Unlock()
	}()
	if !admission.standing {
		if inFlight {
			candidate, err := self.candidateOf(ctx, entry)
			self.cancelEntry(entry)
			if err == nil {
				self.post(ctx, candidate, &IslandPairingRequest{Form: IslandPairingFormCancel})
			}
			return nil
		}
		return ErrIslandPairingUnknown
	}
	if self.deps.signRevoke == nil || self.deps.applyRevoke == nil {
		return ErrSidecarActNoAuthority
	}
	signed, err := self.deps.signRevoke(ctx, peerId, origin, check)
	if err != nil {
		return err
	}
	if len(signed) == 0 {
		return ErrSidecarActState
	}
	pending := islandPairingUnpair{signed: signed}
	self.stateLock.Lock()
	if entry = self.entries[peerId]; entry != nil && entry.unpairedByPeer != nil || self.unfiled[peerId].byPeer() {
		// the peer ended it, or never admitted this device: it has nothing to take
		pending.flags = islandUnpairInTurn
	}
	self.stateLock.Unlock()
	if err := self.keepLocalUnpair(peerId, pending); err != nil {
		return err
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if entry = self.entries[peerId]; entry == nil {
		entry = &islandPairingEntry{pairingId: NewId(), peerId: peerId}
		self.entries[peerId] = entry
	}
	self.endWithLock(entry, now)
	entry.filing = islandFilingNone
	entry.unpair = &islandPairingUnpair{signed: bytes.Clone(signed), flags: pending.flags}
	self.refused[peerId] = true
	self.stateLock.Unlock()
	// the kept revocation refuses the peer from here on
	self.setUnfiled(peerId, nil)
	self.forgetStated(peerId)
	self.changed()

	applyCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(self.ctx, cancel)()
	applied := self.applyLocalUnpair(applyCtx, peerId, &pending)
	if pending.flags&islandUnpairNeedsConfirmation == 0 &&
		(!applied || pending.flags&islandUnpairInTurn == 0 || !self.finishUnpair(peerId, pending)) {
		self.startHandOff(peerId, pending, !applied)
	}
	self.syncListen()
	self.changed()
	return nil
}

// Starts the retry worker for a local unpairing unless it already runs.
func (self *islandPairingEngine) startHandOff(peerId Id, pending islandPairingUnpair, delayFirst bool) {
	if pending.flags&islandUnpairNeedsConfirmation != 0 || self.ctx.Err() != nil {
		return
	}
	self.stateLock.Lock()
	running := self.handingOff[peerId]
	self.handingOff[peerId] = true
	self.stateLock.Unlock()
	if !running {
		go self.handOff(peerId, pending, delayFirst)
	}
}

// Loads the durable local and incoming unpairings once. Access to paired peers fails closed while the records
// cannot be loaded. Every local unpairing resumes with its original signed bytes.
func (self *islandPairingEngine) resume() error {
	if self.ctx.Err() != nil {
		return self.ctx.Err()
	}
	self.stateLock.Lock()
	resumed := self.resumed
	self.stateLock.Unlock()
	if resumed || self.deps.loadUnpairs == nil {
		return nil
	}
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	if self.ctx.Err() != nil {
		return self.ctx.Err()
	}
	records, err := self.deps.loadUnpairs(sidecarPendingUnpairPrefix)
	if err != nil {
		return err
	}
	taken, err := self.deps.loadUnpairs(sidecarUnpairedByPrefix)
	if err != nil {
		return err
	}
	pending := make(map[Id]islandPairingUnpair, len(records))
	for peerId, record := range records {
		unpair, err := decodeIslandPairingUnpair(record)
		if err != nil {
			return err
		}
		pending[peerId] = unpair
	}
	unfiled, err := self.loadUnfiled()
	if err != nil {
		return err
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if self.resumed {
		self.stateLock.Unlock()
		return nil
	}
	self.resumed = true
	self.unfiled = unfiled
	if self.deps.filing != nil {
		// confirmed in an earlier run of the device, its admission still to land. Read under the lock, which
		// admissionPosted takes after a statement is dropped, so none that ended meanwhile is left waiting
		for peerId, peerKey := range self.deps.filing() {
			if self.entries[peerId] == nil {
				self.entries[peerId] = &islandPairingEntry{pairingId: NewId(), peerId: peerId, peerKey: peerKey, state: IslandPairingConfirming,
					confirmed: true, peerConfirmed: true, filing: islandFilingPending, since: now}
			}
		}
	}
	for peerId, kept := range unfiled {
		if self.entries[peerId] == nil && kept.flags&islandUnfiledRead == 0 {
			self.unfiledEntryWithLock(peerId)
		}
	}
	entryOf := func(peerId Id) *islandPairingEntry {
		entry := self.entries[peerId]
		if entry == nil {
			entry = &islandPairingEntry{pairingId: NewId(), peerId: peerId}
			self.endWithLock(entry, now)
			self.entries[peerId] = entry
		}
		self.refused[peerId] = true
		return entry
	}
	for peerId, signed := range taken {
		entryOf(peerId).unpairedByPeer = bytes.Clone(signed)
	}
	for peerId, unpair := range pending {
		entry := entryOf(peerId)
		entry.unpair = &unpair
	}
	self.stateLock.Unlock()
	for peerId, unpair := range pending {
		self.startHandOff(peerId, unpair, false)
	}
	for peerId := range unfiled {
		self.startTelling(peerId)
	}
	return nil
}

// Applies the local revoke and keeps the exact entry's success before a remote hand-off can use it.
func (self *islandPairingEngine) applyLocalUnpair(ctx context.Context, peerId Id, pending *islandPairingUnpair) bool {
	if pending.flags&islandUnpairApplied != 0 {
		return true
	}
	if self.deps.applyRevoke == nil {
		return false
	}
	updated := *pending
	err := self.deps.applyRevoke(ctx, peerId, pending.signed)
	switch {
	case err == nil:
		updated.flags |= islandUnpairApplied
	case errors.Is(err, errIslandPairingUnpairExpired):
		updated.flags |= islandUnpairNeedsConfirmation
	default:
		return false
	}
	if self.keepLocalUnpair(peerId, updated) != nil {
		return false
	}
	*pending = updated
	return err == nil
}

// Removes completed journal work once the verified authority reports the local revocation. The refusal survives
// a restart while the authority catches up, including after a remote acknowledgement.
func (self *islandPairingEngine) finishUnpair(peerId Id, pending islandPairingUnpair) bool {
	self.deps.journalLock.Lock()
	defer self.deps.journalLock.Unlock()
	if self.ctx.Err() != nil || !self.admission(peerId).revoked || self.deps.dropUnpair == nil {
		return false
	}
	self.stateLock.Lock()
	entry := self.entries[peerId]
	hasReceipt := entry != nil && entry.unpairedByPeer != nil
	self.stateLock.Unlock()
	if hasReceipt && self.deps.dropUnpair(sidecarUnpairedByPrefix, peerId) != nil {
		return false
	}
	if self.deps.dropUnpair(sidecarPendingUnpairPrefix, peerId) != nil {
		return false
	}
	self.stateLock.Lock()
	if entry = self.entries[peerId]; entry != nil && entry.unpair != nil && bytes.Equal(entry.unpair.signed, pending.signed) {
		entry.unpair = nil
		entry.unpairedByPeer = nil
	}
	self.stateLock.Unlock()
	return true
}

// Retries the same local act until it has a durable entry, then hands it off unless the peer already unpaired us.
// Once acknowledged, only journal cleanup retries.
func (self *islandPairingEngine) handOff(peerId Id, pending islandPairingUnpair, delayFirst bool) {
	settings := self.settings()
	defer func() {
		self.stateLock.Lock()
		delete(self.handingOff, peerId)
		self.stateLock.Unlock()
		self.syncListen()
		self.changed()
	}()
	inTurn := pending.flags&islandUnpairInTurn != 0
	acknowledged := pending.flags&islandUnpairAcknowledged != 0
	for {
		if !delayFirst && self.ctx.Err() == nil && self.mayUnpair() == nil && self.applyLocalUnpair(self.ctx, peerId, &pending) {
			if !inTurn && !acknowledged {
				acknowledged = self.tryHandOff(peerId, pending.signed)
			}
			if acknowledged && pending.flags&islandUnpairAcknowledged == 0 {
				delivered := pending
				delivered.flags |= islandUnpairAcknowledged
				if self.keepLocalUnpair(peerId, delivered) == nil {
					pending = delivered
					self.changed()
				}
			}
			if (inTurn || pending.flags&islandUnpairAcknowledged != 0) && self.finishUnpair(peerId, pending) {
				return
			}
		}
		if pending.flags&islandUnpairNeedsConfirmation != 0 {
			return
		}
		delayFirst = false
		select {
		case <-self.ctx.Done():
			return
		case <-self.deps.clock.After(settings.UnpairRetryInterval):
		}
	}
}

// Whether the admitted peer's pairing route acknowledged this signed revoke.
func (self *islandPairingEngine) tryHandOff(peerId Id, signed []byte) bool {
	admission := self.admission(peerId)
	if admission.identityKeySha256 == ([bridge.SigningKeyHashSize]byte{}) || (!admission.standing && !admission.revoked) {
		return false
	}
	candidate, err := self.candidate(self.ctx, peerId)
	if err != nil {
		return false
	}
	target := *candidate
	target.expectedKeySha256 = admission.identityKeySha256
	posted, err := self.post(self.ctx, &target, &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: signed})
	return err == nil && posted.answer.State == IslandPairingAnswerUnpaired && posted.answer.Refusal == ""
}

// Whether a peer is refused locally: it unpaired this device, or this island unpaired it.
func (self *islandPairingEngine) peerRefused(peerId Id) bool {
	if self.resume() != nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusedWithLock(peerId)
}

// The pairing route (storage_pair_route.go's handler, minus HTTP): one form from peer, whose key its stream's Hello
// verified.
func (self *islandPairingEngine) serve(ctx context.Context, peer *islandPairingPeer, request *IslandPairingRequest) *IslandPairingAnswer {
	refused := &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	if request == nil || peer == nil || len(peer.identityPublicKey) == 0 || peer.sidecarId == (Id{}) {
		return refused
	}
	if request.Form == IslandPairingFormUnpair {
		if self.mayUnpair() != nil {
			return refused
		}
	} else if request.Form == IslandPairingFormUnfiled {
		if self.mayUnpair() != nil {
			return &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
		}
	} else if self.allowed() != nil {
		return refused
	}
	if _, thisId, _, err := self.deps.self(); err != nil || thisId == peer.sidecarId {
		return refused
	}
	if err := self.resume(); err != nil {
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
	}
	if request.Form == IslandPairingFormUnpair {
		return self.serveUnpair(peer, request)
	}
	if request.Form == IslandPairingFormUnfiled {
		return self.serveUnfiled(ctx, peer)
	}
	admission := self.admission(peer.sidecarId)
	switch request.Form {
	case IslandPairingFormReach:
		// a paired device's alone: a standing bit-5 admission under the key its Hello verified
		if !admission.standing || !admission.matchesKey(peer.identityPublicKey) || self.peerRefused(peer.sidecarId) || self.deps.reach == nil {
			return refused
		}
		reach, err := self.deps.reach(ctx, peer.sidecarId)
		if err != nil || reach == nil {
			return refused
		}
		peerKeySha256 := bridge.SigningKeyHash(peer.identityPublicKey)
		self.takeSshKey(peer.sidecarId, peerKeySha256, request.SshKey, false)
		return &IslandPairingAnswer{State: IslandPairingAnswerReach, Reach: reach, SshKey: self.ownSshKey(peer.sidecarId, peerKeySha256)}
	case IslandPairingFormOffer, IslandPairingFormConfirm, IslandPairingFormCancel:
	default:
		return refused
	}
	if islandPairingAdmissionCheck(admission, peer.identityPublicKey) != nil {
		return refused
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if !self.openWithLock(now) {
		self.stateLock.Unlock()
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalClosed}
	}
	entry := self.entries[peer.sidecarId]
	sameRun := entry != nil && entry.state != IslandPairingEnded && bytes.Equal(entry.peerKey, peer.identityPublicKey)
	if request.Form == IslandPairingFormCancel {
		// a cancel only narrows, so api is not asked
		if sameRun {
			entry.peerRuns = false
			if !entry.filed() {
				self.endWithLock(entry, now)
			}
		}
		self.stateLock.Unlock()
		self.changed()
		return &IslandPairingAnswer{State: IslandPairingAnswerCancelled}
	}
	untagged := sameRun && entry.untagged && entry.clientId == peer.clientId
	self.stateLock.Unlock()
	if !untagged {
		// api's word can only refuse (question storage-plan-pair-tagged-client)
		if self.checkUntagged(ctx, peer.clientId) != nil {
			return refused
		}
	}
	if request.Form == IslandPairingFormOffer {
		return self.serveOffer(peer, admission)
	}
	return self.serveConfirm(ctx, peer, request)
}

// An offer from peer: its own offer, or its acceptance of the one this device made.
func (self *islandPairingEngine) serveOffer(peer *islandPairingPeer, admission islandPairingAdmission) *IslandPairingAnswer {
	number, err := self.number(peer.identityPublicKey)
	if err != nil {
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if !self.openWithLock(now) {
		self.stateLock.Unlock()
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalClosed}
	}
	if self.pairingBlockedWithLock(peer.sidecarId, admission) {
		self.stateLock.Unlock()
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	}
	entry := self.entries[peer.sidecarId]
	if entry == nil || entry.state == IslandPairingEnded || !bytes.Equal(entry.peerKey, peer.identityPublicKey) {
		// a new run, whatever the last one held: a new key drops the admission signed for the old one
		kept := entry
		entry = &islandPairingEntry{pairingId: NewId(), peerId: peer.sidecarId, state: IslandPairingIncoming, since: now}
		if kept != nil {
			entry.unpairedByPeer, entry.unpair = kept.unpairedByPeer, kept.unpair
		}
		self.entries[peer.sidecarId] = entry
	}
	entry.clientId = peer.clientId
	entry.peerKey = bytes.Clone(peer.identityPublicKey)
	entry.number = number
	entry.untagged = true
	if admission.standing {
		// this island admits the peer already, under this key: its person confirmed it before
		entry.confirmed = true
	}
	answer := &IslandPairingAnswer{}
	switch entry.state {
	case IslandPairingOffered:
		// the peer accepts what this device offered
		entry.state = IslandPairingConfirming
		entry.since = now
		answer.State = IslandPairingAnswerConfirming
	case IslandPairingConfirming:
		answer.State = IslandPairingAnswerConfirming
	case IslandPairingPaired:
		entry.peerRuns = true
		answer.State = IslandPairingAnswerConfirmed
	default:
		answer.State = IslandPairingAnswerOffered
	}
	if entry.confirmed {
		answer.State = IslandPairingAnswerConfirmed
	}
	self.stateLock.Unlock()
	self.changed()
	return answer
}

// The peer's person's answer: a mismatch cancels both; a match is kept, and files this island's held admission where
// its own person confirmed too.
func (self *islandPairingEngine) serveConfirm(ctx context.Context, peer *islandPairingPeer, request *IslandPairingRequest) *IslandPairingAnswer {
	cancelled := &IslandPairingAnswer{State: IslandPairingAnswerCancelled}
	peerKeySha256 := bridge.SigningKeyHash(peer.identityPublicKey)
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	if !self.openWithLock(now) {
		self.stateLock.Unlock()
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalClosed}
	}
	entry := self.entries[peer.sidecarId]
	if entry == nil || entry.state == IslandPairingEnded || !bytes.Equal(entry.peerKey, peer.identityPublicKey) {
		self.stateLock.Unlock()
		return cancelled
	}
	if entry.filed() {
		// filed already: the peer may have lost this side's answer
		entry.peerRuns = false
		self.stateLock.Unlock()
		if request.Match {
			self.takeSshKey(peer.sidecarId, peerKeySha256, request.SshKey, true)
			return &IslandPairingAnswer{State: IslandPairingAnswerConfirmed, SshKey: self.ownSshKey(peer.sidecarId, peerKeySha256)}
		}
		return cancelled
	}
	if !request.Match {
		self.endWithLock(entry, now)
		self.stateLock.Unlock()
		self.changed()
		return cancelled
	}
	entry.peerConfirmed = true
	entry.peerSshKey = bytes.Clone(request.SshKey)
	confirmed := entry.confirmed
	self.stateLock.Unlock()
	self.changed()
	if !confirmed {
		return &IslandPairingAnswer{State: IslandPairingAnswerConfirming}
	}
	if err := self.fileEntry(ctx, entry); err != nil {
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
	}
	return &IslandPairingAnswer{State: IslandPairingAnswerConfirmed, SshKey: self.ownSshKey(peer.sidecarId, peerKeySha256)}
}

// The peer's unpairing: verified under its key and kept, it is refused here at once; this island's own revocation
// waits for the person's answer.
func (self *islandPairingEngine) serveUnpair(peer *islandPairingPeer, request *IslandPairingRequest) *IslandPairingAnswer {
	refused := &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}
	if self.deps.verifyRevoke == nil || self.deps.verifyRevoke(request.Revoke, peer.sidecarId, peer.identityPublicKey) != nil {
		return refused
	}
	self.deps.journalLock.Lock()
	changed := false
	defer func() {
		self.deps.journalLock.Unlock()
		if changed {
			self.changed()
		}
	}()
	if self.ctx.Err() != nil {
		return refused
	}
	admission := self.admission(peer.sidecarId)
	if self.unpairsUnfiledWithJournal(peer, admission) {
		if self.markUnfiledWithJournal(peer.sidecarId, islandUnfiledTold) != nil {
			return &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
		}
		changed = true
		return &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}
	}
	if !admission.matchesKey(peer.identityPublicKey) || (!admission.standing && !admission.revoked) {
		// only a device this island paired with hands an unpairing
		return refused
	}
	if admission.revoked {
		// this island's own revocation stands already: nothing left to refuse or to ask
		return &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	entry := self.entries[peer.sidecarId]
	if entry == nil {
		entry = &islandPairingEntry{pairingId: NewId(), peerId: peer.sidecarId}
		self.entries[peer.sidecarId] = entry
	}
	entry.clientId = peer.clientId
	entry.peerKey = bytes.Clone(peer.identityPublicKey)
	self.endWithLock(entry, now)
	entry.filing = islandFilingNone
	entry.unpairedByPeer = bytes.Clone(request.Revoke)
	// refused at once, whether or not the record keeps
	self.refused[peer.sidecarId] = true
	self.stateLock.Unlock()
	self.forgetStatedWithJournal(peer.sidecarId)
	changed = true
	if self.deps.keepUnpair == nil || self.deps.keepUnpair(sidecarUnpairedByPrefix, peer.sidecarId, request.Revoke) != nil {
		return &IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}
	}
	return &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}
}

// entry as storage.pairings lists it, its number while confirming; own is storage.pair's own answer, which carries
// the number of a pairing this device offered too.
func (self *islandPairingEngine) listedWithLock(entry *islandPairingEntry, own bool) *IslandPairing {
	listed := &IslandPairing{
		PairingId:      entry.pairingId,
		PeerId:         entry.peerId,
		State:          entry.state,
		Confirmed:      entry.confirmed,
		PeerConfirmed:  entry.peerConfirmed,
		UnpairedByPeer: entry.unpairedByPeer != nil,
	}
	if entry.unpair != nil {
		listed.UnpairNeedsConfirmation = entry.unpair.flags&islandUnpairNeedsConfirmation != 0
		listed.HandOffPending = !listed.UnpairNeedsConfirmation && entry.unpair.flags&(islandUnpairInTurn|islandUnpairAcknowledged) == 0
	}
	if entry.asked && (entry.state == IslandPairingConfirming || (own && entry.state == IslandPairingOffered)) {
		// shown only once this device's person asked for the pairing
		listed.Number = entry.number
	}
	if entry.filed() {
		listed.Confirmed, listed.PeerConfirmed = true, true
		listed.FilingPending = entry.state != IslandPairingPaired
	}
	listed.NotFiled = entry.notFiled()
	listed.NotFiledByPeer = listed.NotFiled && self.unfiled[entry.peerId].byPeer()
	if !entry.since.IsZero() {
		listed.SinceMs = entry.since.UnixMilli()
	}
	return listed
}

// The peer's listing, with what the Sidecar knows of it; nil for none.
func (self *islandPairingEngine) listed(ctx context.Context, peerId Id) *IslandPairing {
	self.stateLock.Lock()
	entry := self.entries[peerId]
	var listed *IslandPairing
	if entry != nil {
		listed = self.listedWithLock(entry, true)
	}
	self.stateLock.Unlock()
	if listed != nil {
		self.describe(ctx, listed)
	}
	return listed
}

// Fills what the engine does not hold: the peer's name and whether it is the mail receiver.
func (self *islandPairingEngine) describe(ctx context.Context, listed *IslandPairing) {
	if self.deps.deviceName != nil {
		listed.DeviceName = self.deps.deviceName(listed.PeerId)
	}
	if self.deps.receiver != nil && listed.State == IslandPairingPaired {
		listed.Receiver = self.deps.receiver(ctx, listed.PeerId)
	}
}

// What storage.pairings answers: this island's pairings, those in flight and those its config admits, and the
// candidates while pairing is allowed. Retired where a network store stands.
func (self *islandPairingEngine) list(ctx context.Context) (*IslandPairings, error) {
	retired := self.deps.retired != nil && self.deps.retired()
	if err := self.mayUnpair(); err != nil && !retired {
		// Hosted storage and a browser's island have no pairs to list.
		return nil, err
	}
	if err := self.resume(); err != nil {
		return nil, err
	}
	now := self.deps.clock.Now()
	retention := self.settings().EndedRetention
	answer := &IslandPairings{Pairings: []*IslandPairing{}, Candidates: []*IslandPairingCandidate{}}
	admitted := map[Id]bool{}
	if self.deps.admitted != nil {
		for _, peer := range self.deps.admitted() {
			admitted[peer.SidecarId] = true
		}
	}
	listedPeers := map[Id]bool{}
	self.stateLock.Lock()
	answer.Open = !retired && self.openWithLock(now)
	if answer.Open {
		answer.OpenUntilMs = self.openUntil.UnixMilli()
	}
	for peerId, entry := range self.entries {
		waiting := entry.unpair != nil || entry.unpairedByPeer != nil
		if entry.state == IslandPairingEnded && !waiting {
			if retention <= now.Sub(entry.endedAt) && !entry.notFiled() {
				delete(self.entries, peerId)
				continue
			}
			if admitted[peerId] && !self.refusedWithLock(peerId) {
				// an ended run beside a standing admission: the admission is what lists
				continue
			}
		}
		listed := self.listedWithLock(entry, false)
		if retired && listed.State != IslandPairingEnded {
			listed.State, listed.Number = IslandPairingRetired, ""
		}
		answer.Pairings = append(answer.Pairings, listed)
		listedPeers[peerId] = true
	}
	self.stateLock.Unlock()
	for peerId := range admitted {
		if listedPeers[peerId] {
			continue
		}
		state := IslandPairingPaired
		if retired {
			state = IslandPairingRetired
		}
		// read from the config alone: its id is the peer's, the same at every read
		answer.Pairings = append(answer.Pairings, &IslandPairing{PairingId: peerId, PeerId: peerId, State: state, Confirmed: true, PeerConfirmed: true})
	}
	for _, listed := range answer.Pairings {
		self.describe(ctx, listed)
	}
	slices.SortFunc(answer.Pairings, func(a *IslandPairing, b *IslandPairing) int { return bytes.Compare(a.PeerId.Bytes(), b.PeerId.Bytes()) })
	if !retired && self.allowed() == nil && self.deps.candidates != nil {
		// the list is live: a failure to read it lists none, and an offer then answers STORAGE_PAIR_OFFLINE
		if candidates, err := self.deps.candidates(ctx); err == nil {
			_, thisId, _, _ := self.deps.self()
			for _, candidate := range candidates {
				if candidate == nil || candidate.SidecarId == thisId || admitted[candidate.SidecarId] {
					continue
				}
				listed := *candidate
				if self.deps.deviceName != nil {
					listed.DeviceName = self.deps.deviceName(candidate.SidecarId)
				}
				answer.Candidates = append(answer.Candidates, &listed)
			}
		}
	}
	return answer, nil
}

// The status fields: paired peers and whether a pairing waits for a comparison.
func (self *islandPairingEngine) status(state *SidecarStorageState) {
	if state.Mode != string(StorageModeIsland) {
		return
	}
	paired := map[Id]bool{}
	if self.deps.admitted != nil {
		for _, peer := range self.deps.admitted() {
			paired[peer.SidecarId] = true
		}
	}
	now := self.deps.clock.Now()
	self.stateLock.Lock()
	self.openWithLock(now)
	for peerId, entry := range self.entries {
		switch entry.state {
		case IslandPairingPaired:
			paired[peerId] = true
		case IslandPairingIncoming, IslandPairingOffered, IslandPairingConfirming:
			state.PairingPending = true
		}
	}
	for peerId := range paired {
		if self.refusedWithLock(peerId) {
			delete(paired, peerId)
		}
	}
	self.stateLock.Unlock()
	state.Paired = len(paired)
}

// The legs with sockets set this, filling the deps that need them: the post to a peer's evs/store pairing route, the
// online island listeners, api's tagged word and the island's evs/store registration (storage_pair_route.go).
// Elsewhere it stays nil, and every offer answers STORAGE_PAIR_OFFLINE.
var islandPairingTransportFor func(sidecar *Sidecar, deps *islandPairingDeps)

// The name island pairing's storage status source registers under (storage_status.go's sources).
const storagePairingStatusSource = "pairing"

// The local pairing engine for the network currently open. The engine's lifetime ends on Lock or network change.
func (self *Sidecar) islandPairings() *islandPairingEngine {
	device := &self.storage
	device.pairingStatusOnce.Do(func() {
		self.RegisterStorageStatusSource(storagePairingStatusSource, func(state *SidecarStorageState) {
			device.pairingLock.Lock()
			pairing, _ := device.pairing.(*islandPairingEngine)
			device.pairingLock.Unlock()
			if pairing != nil && pairing.ctx.Err() == nil {
				pairing.status(state)
			}
		})
	})
	device.pairingLock.Lock()
	defer device.pairingLock.Unlock()
	networkId := self.islandPairingNetworkId()
	if previous, ok := device.pairing.(*islandPairingEngine); ok {
		if previous.deps.networkId == networkId && previous.ctx.Err() == nil {
			return previous
		}
		previous.close()
	}
	deps := islandPairingDeps{
		clock:       self.clock,
		settings:    func() *SidecarStoragePairingSettings { return self.storageSettings().Pairing },
		networkId:   networkId,
		journalLock: &device.pairingJournal,
		self:        self.islandPairingSelf,
		allowed: func() error {
			if networkId == (Id{}) || self.islandPairingNetworkId() != networkId {
				return ErrSidecarNoIdentity
			}
			return self.islandPairingAllowed()
		},
		unpairAllowed: func() error {
			if networkId == (Id{}) || self.islandPairingNetworkId() != networkId {
				return ErrSidecarNoIdentity
			}
			return self.islandUnpairAllowed()
		},
		retired:      func() bool { return self.StorageMode() == StorageModeNetwork },
		admission:    self.islandPairingAdmission,
		configRead:   func() bool { return self.authority() != nil },
		admitted:     self.islandPairingAdmitted,
		left:         self.islandPairingLeft,
		hold:         self.holdIslandPairingAdmit,
		signRevoke:   self.signIslandPairingRevoke,
		verifyRevoke: self.verifyIslandPairingRevoke,
		reach:        self.answerPairReach,
		receiver:     self.islandPairingReceiver,
		deviceName:   self.storageHolderConfigName,
		filing:       self.islandPairingFiling,
		keepUnpair: func(prefix string, peerId Id, record []byte) error {
			return keepUnpairRecord(self.islandPairingSecrets(networkId), prefix, peerId, record)
		},
		dropUnpair: func(prefix string, peerId Id) error {
			return dropUnpairRecord(self.islandPairingSecrets(networkId), prefix, peerId)
		},
		loadUnpairs: func(prefix string) (map[Id][]byte, error) {
			return unpairRecords(self.islandPairingSecrets(networkId), prefix)
		},
		changed: self.StorageChanged,
	}
	self.pairedSshKeyDeps(networkId, &deps)
	if islandPairingTransportFor != nil {
		islandPairingTransportFor(self, &deps)
	}
	engine := newIslandPairingEngine(deps)
	device.pairing = engine
	return engine
}

// Reads the clock again for the pairing window (islandPairingEngine.checkClock), making no engine where nothing was
// paired yet.
func (self *Sidecar) checkIslandPairingClock() {
	device := &self.storage
	device.pairingLock.Lock()
	pairing, _ := device.pairing.(*islandPairingEngine)
	device.pairingLock.Unlock()
	if pairing != nil {
		pairing.checkClock()
	}
}

// Whether peerId receives the network's mail, as this device's own mail reads its place: the receiver it lists, or the
// one it last read through while that one is away. False where this device runs no mail or receives it itself.
func (self *Sidecar) islandPairingReceiver(ctx context.Context, peerId Id) bool {
	mail, ok := self.mail.Load().(*MailClient)
	if !ok {
		return false
	}
	place, err := mail.Place(ctx)
	return err == nil && place.Receiver != nil && place.Receiver.SidecarId == peerId
}

// Cancels the old store session. Its journal operations check cancellation under the shared journal mutex.
func (self *Sidecar) closeIslandPairings() {
	device := &self.storage
	device.pairingLock.Lock()
	defer device.pairingLock.Unlock()
	if pairing, ok := device.pairing.(*islandPairingEngine); ok {
		pairing.close()
		device.pairing = nil
	}
}

// The enrolled network, falling back to the current signed identity before the run loop adopts it.
func (self *Sidecar) islandPairingNetworkId() Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkId != nil {
		return *self.networkId
	}
	if self.identity != nil {
		return self.identity.NetworkId
	}
	return Id{}
}

// The core namespace of the engine's fixed network. A current identity or network mismatch never selects another
// namespace, even when an old worker and a new enrollment overlap.
func (self *Sidecar) islandPairingSecrets(networkId Id) SidecarSecrets {
	if networkId == (Id{}) {
		return nil
	}
	self.stateLock.Lock()
	current := self.identity != nil && self.identity.NetworkId == networkId &&
		(self.networkId == nil || *self.networkId == networkId)
	secrets := self.coreSecrets
	self.stateLock.Unlock()
	if current && secrets != nil {
		return secrets
	}
	if self.instance != nil && !self.instance.networkRestored(&networkId) {
		return self.instance.secrets(networkId, sidecarCoreSecretsNamespace)
	}
	return nil
}

// This device's network, sidecar and identity key.
func (self *Sidecar) islandPairingSelf() (Id, Id, []byte, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return Id{}, Id{}, nil, ErrSidecarNoIdentity
	}
	return identity.NetworkId, identity.SidecarId, bytes.Clone(identity.IdentityPublicKey), nil
}

// A remembered island can finish a revocation while the next limits read is pending.
func (self *Sidecar) islandUnpairAllowed() error {
	identity := self.currentIdentity()
	if sidecarSettingsLeg == sidecarLegWorker || identity == nil || identity.NetworkId == (Id{}) ||
		self.islandPairingNetworkId() != identity.NetworkId || self.StorageMode() != StorageModeIsland {
		return ErrIslandPairingRefused
	}
	return nil
}

// Only a local island with current limits for this enrollment may pair. A browser's island
// pairs with none (§18's D-SDK-40). A prior run's mode may still be shown offline.
func (self *Sidecar) islandPairingAllowed() error {
	if sidecarSettingsLeg == sidecarLegWorker {
		return islandPairingErr(ErrIslandPairingRefused, "a browser's island pairs with none", nil)
	}
	identity := self.currentIdentity()
	if identity == nil || identity.SidecarId == (Id{}) {
		return ErrIslandPairingRefused
	}
	mode, holder, _ := self.storageModeForNetwork(&identity.NetworkId)
	switch mode {
	case StorageModeIsland:
		if holder == nil || *holder != identity.SidecarId {
			return ErrIslandPairingRefused
		}
		return nil
	case StorageModeNetwork:
		return islandPairingErr(ErrIslandPairingRefused, "a network store retires the pairings", nil)
	}
	return islandPairingErr(ErrIslandPairingRefused, "pairing requires two local islands", nil)
}

// What this island's verified config holds of peerId.
func (self *Sidecar) islandPairingAdmission(peerId Id) islandPairingAdmission {
	authority := self.authority()
	if authority == nil {
		return islandPairingAdmission{}
	}
	row := admissionForKeyHash(authority, peerId)
	if row == nil || row.Row == nil {
		return islandPairingAdmission{}
	}
	admission := islandPairingAdmission{}
	if keySha256 := row.Row.GetIdentityKeySha256(); len(keySha256) == bridge.SigningKeyHashSize {
		admission.identityKeySha256 = [bridge.SigningKeyHashSize]byte(keySha256)
	}
	switch {
	case row.Row.GetRevokedAt() != 0:
		admission.revoked = true
		admission.unpaired = configUnpairedAdmission(row.Row, peerId) && row.Row.GetRevokedAt() <= authority.Pin().GetVersion()
	case row.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED):
		admission.standing = true
	default:
		admission.other = true
	}
	return admission
}

// The member this device's own admission names, whose device a paired peer is admitted as.
func (self *Sidecar) islandPairingMember() (Id, error) {
	authority := self.authority()
	identity := self.currentIdentity()
	if authority == nil || identity == nil {
		return Id{}, ErrSidecarActNoAuthority
	}
	admission := admissionForKeyHash(authority, identity.SidecarId)
	if admission == nil || admission.MemberId == (Id{}) {
		return Id{}, ErrSidecarActNoAuthority
	}
	return admission.MemberId, nil
}

// Signs and holds this island's SidecarAdmit{bit 5} of the peer, under this device's member, by its own authority.
func (self *Sidecar) holdIslandPairingAdmit(ctx context.Context, peerId Id, peerKey []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (islandPairingHeld, error) {
	memberId, err := self.islandPairingMember()
	if err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		NetworkId:         act.identity.NetworkId.Bytes(),
		SidecarId:         peerId.Bytes(),
		IdentityPublicKey: bytes.Clone(peerKey),
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          memberId.Bytes(),
		Capabilities:      uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
	}); err != nil {
		return nil, err
	}
	// the number that the person compared, for the prompt alone: without it the device goes by its id
	number, _ := self.islandPairings().number(peerKey)
	held, err := act.Hold(self.letsInDevice(ctx, sidecarLetIn{deviceId: peerId, number: number}, nil), check)
	if err != nil {
		return nil, err
	}
	return islandPairingHeldAct{sidecar: self, held: held}, nil
}

// A held act as the engine files it.
type islandPairingHeldAct struct {
	sidecar *Sidecar
	held    *sidecarHeldAct
}

// Files the held admission: kept in the pending records, then posted to this island's log, then waited for in this
// device's own state, which the follower reads from the log.
func (self islandPairingHeldAct) File(ctx context.Context) error {
	pins, err := self.held.File(ctx)
	for _, pin := range pins {
		self.sidecar.awaitFiledAdmission(ctx, pin)
	}
	return err
}

// The peer a signed statement admits as a paired device and the identity key it names, nil for any other statement.
func islandPairingAdmitted(signedBytes []byte) (*Id, []byte) {
	signed, admit := &bridge.Signed{}, &protocol.SidecarAdmit{}
	if proto.Unmarshal(signedBytes, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
		proto.Unmarshal(signed.GetBody(), admit) != nil || admit.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) == 0 {
		return nil, nil
	}
	peerId, err := IdFromBytes(admit.GetSidecarId())
	if err != nil {
		return nil, nil
	}
	return &peerId, admit.GetIdentityPublicKey()
}

// The peers a pending statement of this device admits, each with the identity key it names.
func (self *Sidecar) islandPairingFiling() map[Id][]byte {
	filing := map[Id][]byte{}
	pendings, err := self.pendingStatements()
	if err != nil {
		return filing
	}
	for _, pending := range pendings {
		if peerId, peerKey := islandPairingAdmitted(pending.signed); peerId != nil {
			filing[*peerId] = peerKey
		}
	}
	return filing
}

// Tells the pairing a pending statement belongs to that it landed, or was dropped and lands no more.
func (self *Sidecar) pairingAdmissionPosted(pending *sidecarPendingStatement, landed bool) {
	if peerId, _ := islandPairingAdmitted(pending.signed); peerId != nil {
		self.islandPairings().admissionPosted(*peerId, landed)
	}
}

// Waits until this device's config holds the log up to pin, at most FiledAdmissionWait. The admission is filed whether
// or not it comes in time, so a wait that ends early is only told.
func (self *Sidecar) awaitFiledAdmission(ctx context.Context, pin *bridge.AuthPin) {
	follower := self.ConfigFollower()
	if follower == nil || pin == nil {
		return
	}
	client := follower.Client()
	if client == nil {
		return
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.storageSettings().Pairing.FiledAdmissionWait, cancel)
	defer stop()
	if _, err := client.WaitForPin(waitCtx, pin.GetVersion()); err != nil {
		self.log.Infof("[config]a pairing's admission is filed at %d and not yet in this device's state: %s\n", pin.GetVersion(), err)
	}
}

// Signs this island's SidecarRevoke{unpaired} after the required presence check, leaving filing to the journal.
func (self *Sidecar) signIslandPairingRevoke(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error) {
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		SidecarId: peerId.Bytes(),
		Reason:    bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED,
	}); err != nil {
		return nil, err
	}
	held, err := act.Hold(ctx, check)
	if err != nil {
		return nil, err
	}
	signed := held.Signed()
	if len(signed) != 1 {
		return nil, ErrSidecarActState
	}
	return signed[0], nil
}

// Verifies a peer's Signed SidecarRevoke{unpaired} of this device under the key its Hello verified.
func (self *Sidecar) verifyIslandPairingRevoke(signedBytes []byte, peerId Id, peerKey []byte) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	return verifyIslandPairingRevoke(signedBytes, peerKey, identity.NetworkId, peerId, identity.SidecarId)
}

// Checks a SidecarRevoke{unpaired} of targetId in networkId against the signer's authenticated identity.
func verifyIslandPairingRevoke(signedBytes []byte, signerKey []byte, networkId, signerId, targetId Id) error {
	purpose, _ := sidecarIdentitySignedPurpose(bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return err
	}
	if !bytes.Equal(signed.GetSignerId(), signerId.Bytes()) || len(signed.GetKeyId()) != 0 {
		return ErrIslandPairingRefused
	}
	if err := bridge.VerifySigned(signed, purpose, bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedKeyAlgSigning, signerKey); err != nil {
		return err
	}
	revoke := &bridge.SidecarRevoke{}
	if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
		return err
	}
	if !bytes.Equal(revoke.GetSidecarId(), targetId.Bytes()) || revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED ||
		!bytes.Equal(revoke.GetHeader().GetNetworkId(), networkId.Bytes()) {
		return ErrIslandPairingRefused
	}
	return nil
}

// Keeps an unpairing under prefix: pending-unpair/<peer> or unpaired-by/<peer>.
func keepUnpairRecord(secrets SidecarSecrets, prefix string, peerId Id, signed []byte) error {
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	record := make([]byte, 0, 1+len(signed))
	record = append(record, sidecarUnpairRecordVersion)
	return secrets.Put(prefix+peerId.String(), append(record, signed...))
}

// Drops an unpairing's record: its hand-off landed, or this island's own revocation answered it.
func dropUnpairRecord(secrets SidecarSecrets, prefix string, peerId Id) error {
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Delete(prefix + peerId.String())
}

// Every unpairing kept under prefix, by peer.
func unpairRecords(secrets SidecarSecrets, prefix string) (map[Id][]byte, error) {
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, err := secrets.List(prefix)
	if err != nil {
		return nil, err
	}
	records := map[Id][]byte{}
	for _, name := range names {
		peerId, err := ParseId(strings.TrimPrefix(name, prefix))
		if err != nil {
			continue
		}
		record, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(record) < 2 || record[0] != sidecarUnpairRecordVersion {
			return nil, fmt.Errorf("%w: an unpairing's record", ErrSidecarStoreFailed)
		}
		records[peerId] = record[1:]
	}
	return records, nil
}

// The devices this island is paired with: its standing bit-5 admissions under this device's member, less each peer
// refused here at once, before this island's config says so (an unpairing it handed, or one the peer handed and its
// person has not answered yet). What reach reads, the bridge's routing of paired devices among it
// (storage-bridge-paired), so one unpairing ends both directions at once.
func (self *Sidecar) PairedPeers() []PairedPeer {
	engine := self.islandPairings()
	return slices.DeleteFunc(self.islandPairingAdmitted(), func(peer PairedPeer) bool {
		return engine.peerRefused(peer.SidecarId)
	})
}

// The standing bit-5 admissions of this island under this device's member, as its verified config holds them: what
// the engine lists beside its pairings in flight.
func (self *Sidecar) islandPairingAdmitted() []PairedPeer {
	authority := self.authority()
	memberId, err := self.islandPairingMember()
	if authority == nil || err != nil {
		return nil
	}
	peers := []PairedPeer{}
	for _, device := range authority.MemberDevices(memberId) {
		if device == nil || device.Row == nil || device.Row.GetRevokedAt() != 0 || !device.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) {
			continue
		}
		sidecarId, err := IdFromBytes(device.Row.GetSidecarId())
		if err != nil {
			continue
		}
		keySha256 := device.Row.GetIdentityKeySha256()
		if len(keySha256) != bridge.SigningKeyHashSize {
			continue
		}
		peers = append(peers, PairedPeer{SidecarId: sidecarId, IdentityKeySha256: [bridge.SigningKeyHashSize]byte(keySha256)})
	}
	return peers
}

// Whether this island's verified log holds a device it left when the network's store became it, neither paired nor
// admitted since (storage_leave.go).
func (self *Sidecar) islandPairingLeft() bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	if _, designated := state.StoreIndexer(); designated {
		return false
	}
	for _, row := range state.sidecars {
		if configLeftMemberDevice(row) {
			return true
		}
	}
	return false
}

// §5.8's storage.pairings: this island's pairings and the candidates. A plain read that signs and moves nothing.
func (self *Sidecar) IslandPairings(ctx context.Context) (*IslandPairings, error) {
	return self.islandPairings().list(ctx)
}

// Opens pairing on this device for Storage.Pairing.PairingOpenTimeout, answering when it closes: the person's
// explicit act, never MCP's, a hook's or an unconfirmed call's.
func (self *Sidecar) OpenIslandPairing(origin SidecarActOrigin) (time.Time, error) {
	return self.islandPairings().open(origin)
}

// Offers a pairing to peerId over its evs/store, or accepts the one it offered, answering the pairing with its number.
func (self *Sidecar) StartIslandPairing(ctx context.Context, peerId Id, origin SidecarActOrigin) (*IslandPairing, error) {
	return self.islandPairings().start(ctx, peerId, origin)
}

// The person's answer to the comparison: match signs and holds this island's admission of the peer, filed once the
// peer confirmed too; a mismatch cancels it on both (ErrIslandPairingMismatch).
func (self *Sidecar) ConfirmIslandPairing(ctx context.Context, peerId Id, match bool, origin SidecarActOrigin, check SidecarPresenceCheck) (*IslandPairing, error) {
	return self.islandPairings().confirm(ctx, peerId, match, origin, check)
}

// This island's unpairing of peerId (see the file's comment).
func (self *Sidecar) UnpairIsland(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return self.islandPairings().unpair(ctx, peerId, origin, check)
}

// Whether peerId is refused here at once, before this island's config says so: it handed its unpairing of this
// device, or this island unpaired it. What a reach rule's enforcer reads beside the config.
func (self *Sidecar) IslandPairingPeerRefused(peerId Id) bool {
	return self.islandPairings().peerRefused(peerId)
}

// Asks the paired peer peerId what reach needs of it, by its pairing route's reach form, the answering stream's
// Hello holding the key this island admits it under. ErrIslandPairingUnknown for a device this island is not paired
// with.
func (self *Sidecar) IslandPairReach(ctx context.Context, peerId Id) (*PairReach, error) {
	return islandPairReach(ctx, self.islandPairings(), peerId)
}

// See Sidecar.IslandPairReach.
func islandPairReach(ctx context.Context, engine *islandPairingEngine, peerId Id) (*PairReach, error) {
	admission := engine.admission(peerId)
	if !admission.standing || engine.peerRefused(peerId) {
		return nil, ErrIslandPairingUnknown
	}
	candidate, err := engine.candidate(ctx, peerId)
	if err != nil {
		return nil, err
	}
	posted, err := engine.post(ctx, candidate, &IslandPairingRequest{
		Form: IslandPairingFormReach, SshKey: engine.ownSshKey(peerId, admission.identityKeySha256),
	})
	if err != nil {
		return nil, err
	}
	if !admission.matchesKey(posted.identityPublicKey) {
		return nil, islandPairingErr(ErrIslandPairingRefused, "another key answered than the one this island admits", nil)
	}
	if err := islandPairingAnswerError(posted.answer); err != nil {
		return nil, err
	}
	if posted.answer.State != IslandPairingAnswerReach || posted.answer.Reach == nil {
		return nil, ErrIslandPairingOffline
	}
	engine.takeSshKey(peerId, admission.identityKeySha256, posted.answer.SshKey, false)
	reach := posted.answer.Reach
	if len(reach.Signed) != 0 {
		parties, err := engine.partiesFrom(peerId, admission.identityKeySha256)
		if err != nil {
			return nil, err
		}
		if err := checkPairReachSigned(parties, reach); err != nil {
			return nil, islandPairingErr(ErrIslandPairingRefused, "the other device's signed reach does not check", err)
		}
	}
	if !engine.keepReach(peerId, reach) {
		return nil, ErrIslandPairingUnknown
	}
	return reach, nil
}

// Keeps the reach peerId answered last, false for a peer unpaired while it answered.
func (self *islandPairingEngine) keepReach(peerId Id, reach *PairReach) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refusedWithLock(peerId) {
		return false
	}
	if self.reaches == nil {
		self.reaches = map[Id]*PairReach{}
	}
	self.reaches[peerId] = reach
	return true
}

// The reach peerId answered last since this device started, nil for none and for a device refused here or no longer
// paired. It is not to be changed.
func (self *Sidecar) lastIslandPairReach(peerId Id) *PairReach {
	engine := self.islandPairings()
	if engine.peerRefused(peerId) || !engine.admission(peerId).standing {
		return nil
	}
	engine.stateLock.Lock()
	defer engine.stateLock.Unlock()
	return engine.reaches[peerId]
}
