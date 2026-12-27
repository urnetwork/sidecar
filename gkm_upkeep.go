// A sidecar's key upkeep at gkm (§10.5's readerkey row, §10.6's KeyPackages and acks, D-KEYS-25, D-KEYS-26): what
// every reader keeps current whatever else it does, a read_only device too, all of it under r (FS-106).
//
//   - ReaderKey: a fresh X-Wing pair once the current one is 6 days old, its not_after at most 7 days after signing,
//     never an old pair signed again. The private key and the Signed are kept in the network's keychain.ur (§5.9)
//     before the upload, so a kill between the two uploads the same bytes after the restart, and a replaced or
//     lapsed private key stays until 30 days past its not_after, for what was sealed to it; then it is erased, unless
//     a hold keeps it longer for a value still sealed to it (GkmUpkeepArgs.Held; DESIGN-COMPUTE §25.6). A device's
//     clock may run ahead until its first answer from api corrects it, and gkm takes no key valid past 7 days from
//     its own now: a key signed further ahead than gkm's 10 minutes of skew is no current one once the clock is
//     right, so the next try signs a fresh pair rather than sending that key until its date comes round, and no other
//     time kept while the clock ran ahead holds a check, a KeyPackage or an ack back. Before that first answer the
//     clock may as well run behind, as one that lost its time does: a key gkm took and the KeyPackages' times stand
//     then whatever it shows, and no key is erased by it alone.
//   - Self-check (g0-recheck-0-readerkey-forgery #2, decided): once a day this sidecar reads its own ReaderKey back
//     from gkm and compares the key's digest with those it signed; an unexpired key it never signed raises
//     key_changed naming the foreign digest, an active clone's mark (§10.5), and where gkm serves none, or a key of
//     its own that is not its current one, the current one is sent again in the same pass. One that gkm took and no
//     longer serves is at another gkm: the network's log moved to a new store (§7.9), whose gkm starts with none of
//     its devices' ReaderKeys and KeyPackages, so the KeyPackages go up again as a full set too. Where the api was
//     pointed at another store (GkmApi's storeMoves) the check runs at once, before the ReaderKey step, and one that
//     fails is tried again as an upload is; the acks start over there. So it does where a repo's group was re-formed
//     (CheckReaderKey): the site loss that took the group took the ReaderKeys too (§7.9, §10.6). A device that joins a
//     network's store builds an upkeep there, which hears of no move and finds a key that the keychain says went up:
//     its first check is tried again as an upload is too, until the store it began at answers it. Until gkm answers
//     any of these, CurrentReaderKeySha256 names none, so no late ask is spent on a key that no holder can read.
//   - KeyPackages: a member device keeps up to 128 one-time KeyPackages and a last-resort one at gkm, a full set at
//     first and a refill at each key-packages-low hint, and renews the set and the last-resort before their 90 days
//     lapse. Agents upload only a ReaderKey, and a device recovering by its member's code uploads no KeyPackage
//     until it has anchored (§7.9's anchor, §10.8).
//   - Acks: each group this device is a leaf of, at most once a day, with its newest applied epoch, which retention
//     reads (§10.6's ack row).
//
// One pass does each of these that is due, at start, every UpkeepInterval, at every resync of the hint intake and
// at each refill a hint asks for. A step that fails waits for the next pass, and no step blocks another, but for the
// ReaderKey's upload, which is tried again between passes: no holder seals a delivery to a sidecar gkm serves no
// ReaderKey for, so until it stands rotations stage nothing to this device and an admission's first wrap passes it
// by. A network's first device makes its first upload before its state gives it a scope to present, or while the
// token exchange and gkm are still loading its network's state, and its next pass is an hour off. So an upload that
// failed is tried again ReaderKeyRetryWait later, each failed try in a row ReaderKeyRetryFactor times later up to
// ReaderKeyRetryMaxWait, a 429's Retry-After at least, until a try or a pass uploads it; the backoff goes on across
// passes, which a late ask may ask for once a LateAskInterval, and starts over only after an upload went up. One
// that found no scope to present is tried again as soon as the api's scopes give it one (GkmApi's accessScopes),
// where the api can tell. gkm's 400 and 401, which no try of the same bytes and token mends, wait for the next pass.
//
// Safe for concurrent use. Passes and the ReaderKey's tries between them run one at a time, under passLock, so one
// upload is in flight at most: on the upkeep's own goroutine, or a test's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keychain names upkeep keeps under its namespace: one record per ReaderKey, by its key's digest, and the
// KeyPackage set's times.
const (
	gkmUpkeepReaderKeyPrefix   = "readerkey/"
	gkmUpkeepKeyPackagesRecord = "keypackages"
	// The KeyPackages at the hosted store while the store at home is still in use. No KeyPackage is ever at both.
	gkmUpkeepHostedKeyPackagesRecord = "keypackages-hosted"
)

// An api whose network's repos are at two stores while its storage moves (GkmApi).
type gkmUpkeepHosted interface {
	hostedBeside() bool
}

// A ReaderKey record's format: version | signed_at_ms | not_after_ms | uploaded | seed | signed, integers big
// endian, the signed bytes after their u32 length, which GkmSettings.ReaderKeySignedMaxByteCount bounds.
const (
	gkmUpkeepRecordVersion       = 1
	gkmUpkeepSeedByteCount       = 32
	gkmUpkeepRecordHeadByteCount = 1 + 8 + 8 + 1 + gkmUpkeepSeedByteCount + 4
)

// What a device is, as upkeep needs it: whether it uploads KeyPackages at all.
type GkmUpkeepRole struct {
	// Untagged and not ephemeral: it holds leaves, so it keeps KeyPackages at gkm (§10.6). An agent holds wraps
	// only, and uploads only a ReaderKey.
	MemberDevice bool
	// Recovering by its member's code and not yet anchored (§7.9's anchor): its ReaderKey goes up, its KeyPackages
	// wait.
	AwaitingAnchor bool
	// When this device last joined a group through its last-resort KeyPackage, zero for never
	// (GkmGroupClient.LastResortJoinedAt): a last-resort KeyPackage uploaded before it is replaced at the next pass,
	// since its leaf key is every Welcome's that package served (RFC 9420 §16.8; DESIGN-DETAILS 6.2.2).
	LastResortJoinedAt time.Time
}

// One group this device is a leaf of, with its newest applied epoch.
type GkmAckGroup struct {
	RepoId  Id
	GroupId Id
	Epoch   uint64
}

// What upkeep calls at gkm: GkmApi's methods, so a test fakes them.
type GkmUpkeepApi interface {
	UploadReaderKey(ctx context.Context, readerKey *bridge.Signed) error
	ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error)
	UploadKeyPackages(ctx context.Context, keyPackages [][]byte) error
	Ack(ctx context.Context, repoId Id, groupId Id, epoch uint64) error
}

// What upkeep watches of an api that can tell (GkmApi): whether the client's scopes hold one a ReaderKey's upload can
// present, and a channel closed once that changes, armed at the read. An api that cannot tell leaves an upload that
// found no scope to the backoff.
type gkmUpkeepScopes interface {
	accessScopes() (held bool, changed <-chan struct{})
}

var _ gkmUpkeepScopes = (*GkmApi)(nil)

// What upkeep watches of an api whose store can change (GkmApi): how many it was pointed at, and a channel closed at
// the next, armed at the read. An api that cannot tell has the one store it was built with.
type gkmUpkeepStores interface {
	storeMoves() (count int, changed <-chan struct{})
}

var _ gkmUpkeepStores = (*GkmApi)(nil)

// The ReaderKey upload's retry between passes (the file header): the backoff's wait as it stands, a 429's
// Retry-After, which the next try waits out at least, and whether the last try found no scope to present. Never
// changed once set: noteReaderKeyUpload replaces it.
type gkmReaderKeyRetry struct {
	backoff    time.Duration
	retryAfter time.Duration
	noScope    bool
}

// What NewGkmUpkeep takes.
type GkmUpkeepArgs struct {
	SidecarId Id
	Api       GkmUpkeepApi
	// Signs with the identity key, for ReaderKeys (purpose reader-key).
	Sign GkmSignFunction
	// The network's keychain.ur, under upkeep's own namespace (§5.9).
	Secrets SidecarSecrets
	// MlsEngine.CreateKeyPackage. nil uploads no KeyPackage.
	CreateKeyPackage func(lastResort bool) (*MlsKeyPackage, error)
	// What this device is now. nil reads as an agent: no KeyPackage.
	Role func() GkmUpkeepRole
	// The groups this device is a leaf of now, with their newest applied epochs. nil acks none, until the group
	// sync (KEYS-M2-23) supplies it.
	AckGroups func() []*GkmAckGroup
	// The hint intake, whose key-packages-low and resyncs upkeep takes. nil takes no hint.
	Hints *GkmHints
	// Whether a value sealed to one of this sidecar's ReaderKeys still needs its private half, by the key's digest:
	// upkeep keeps such a key past ReaderKeyKeepAfterNotAfter while it answers true, or answers an error, since a
	// device "keeps a ReaderKey's private half while an entry is sealed to it" (DESIGN-COMPUTE §25.6). nil holds none.
	Held func(keySha256 []byte) (bool, error)
	// key_changed. nil drops it.
	Emit SidecarEventFunction
	// nil takes the defaults.
	Settings *GkmSettings
	// nil is real time.
	Clock Clock
	Log   Logger
	// Whether Clock shows api's time by now, false until an answer of api's has set it. nil is a clock that is right.
	clockRead func() bool
	// A foreground-only member parks between passes and ReaderKey retries.
	beforeWork sidecarWorkWait
}

// One ReaderKey this sidecar signed, as its keychain record holds it.
type gkmReaderKeyRecord struct {
	signedAt  time.Time
	notAfter  time.Time
	uploaded  bool
	seed      []byte
	signed    []byte
	keySha256 []byte
}

// The record's bytes.
func (self *gkmReaderKeyRecord) encode() []byte {
	encoded := make([]byte, 0, gkmUpkeepRecordHeadByteCount+len(self.signed))
	encoded = append(encoded, gkmUpkeepRecordVersion)
	encoded = binary.BigEndian.AppendUint64(encoded, uint64(self.signedAt.UnixMilli()))
	encoded = binary.BigEndian.AppendUint64(encoded, uint64(self.notAfter.UnixMilli()))
	uploaded := byte(0)
	if self.uploaded {
		uploaded = 1
	}
	encoded = append(encoded, uploaded)
	encoded = append(encoded, self.seed...)
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(self.signed)))
	return append(encoded, self.signed...)
}

// A record from its bytes, which have passed the keychain's AEAD, its Signed at most signedMaxByteCount; the decoder
// stays total all the same.
func decodeGkmReaderKeyRecord(encoded []byte, signedMaxByteCount int) (*gkmReaderKeyRecord, error) {
	if len(encoded) < gkmUpkeepRecordHeadByteCount || encoded[0] != gkmUpkeepRecordVersion {
		return nil, fmt.Errorf("%w: a ReaderKey record", ErrGkmMalformed)
	}
	signedLength := binary.BigEndian.Uint32(encoded[gkmUpkeepRecordHeadByteCount-4:])
	if uint64(max(0, signedMaxByteCount)) < uint64(signedLength) || len(encoded) != gkmUpkeepRecordHeadByteCount+int(signedLength) {
		return nil, fmt.Errorf("%w: a ReaderKey record's length", ErrGkmMalformed)
	}
	record := &gkmReaderKeyRecord{
		signedAt: time.UnixMilli(int64(binary.BigEndian.Uint64(encoded[1:9]))),
		notAfter: time.UnixMilli(int64(binary.BigEndian.Uint64(encoded[9:17]))),
		uploaded: encoded[17] == 1,
		seed:     bytes.Clone(encoded[18 : 18+gkmUpkeepSeedByteCount]),
		signed:   bytes.Clone(encoded[gkmUpkeepRecordHeadByteCount:]),
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(record.signed, signed); err != nil {
		return nil, fmt.Errorf("%w: a ReaderKey record's Signed", ErrGkmMalformed)
	}
	body := &protocol.ReaderKey{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, fmt.Errorf("%w: a ReaderKey record's body", ErrGkmMalformed)
	}
	keySha256 := sha256.Sum256(body.GetXwingPublicKey())
	record.keySha256 = keySha256[:]
	return record, nil
}

// The keychain name of a ReaderKey record: its key's digest in hex.
func gkmReaderKeyRecordName(keySha256 []byte) string {
	return gkmUpkeepReaderKeyPrefix + hex.EncodeToString(keySha256)
}

// The KeyPackage set's times, as its keychain record holds them: when one-time KeyPackages last went up, or when
// a refused renewal asks to be tried again less KeyPackageRenewAge, and when the last-resort one did, each zero
// before the first.
type gkmKeyPackageTimes struct {
	refilledAt   time.Time
	lastResortAt time.Time
}

// The record's bytes: two big-endian ms.
func (self *gkmKeyPackageTimes) encode() []byte {
	encoded := binary.BigEndian.AppendUint64(nil, uint64(self.refilledAt.UnixMilli()))
	return binary.BigEndian.AppendUint64(encoded, uint64(self.lastResortAt.UnixMilli()))
}

// The times from their bytes; a zero ms is never.
func decodeGkmKeyPackageTimes(encoded []byte) (*gkmKeyPackageTimes, error) {
	if len(encoded) != 16 {
		return nil, fmt.Errorf("%w: a KeyPackage record", ErrGkmMalformed)
	}
	at := func(ms uint64) time.Time {
		if ms == 0 {
			return time.Time{}
		}
		return time.UnixMilli(int64(ms))
	}
	return &gkmKeyPackageTimes{
		refilledAt:   at(binary.BigEndian.Uint64(encoded[0:8])),
		lastResortAt: at(binary.BigEndian.Uint64(encoded[8:16])),
	}, nil
}

// One sidecar's upkeep. See the file header.
type GkmUpkeep struct {
	ctx      context.Context
	cancel   context.CancelFunc
	args     *GkmUpkeepArgs
	settings *GkmSettings
	clock    Clock
	log      Logger
	done     chan struct{}

	// held across a pass and across a ReaderKey try between passes, so they run one at a time; never taken under
	// stateLock
	passLock sync.Mutex
	// whether the time the item in hand goes by is api's (itemTime), under passLock
	clockRead bool

	stateLock sync.Mutex
	// a pass asked for, by a hint or a resync
	passAsked *MonitorValue[int]
	// a refill asked for by key-packages-low
	refillAsked bool
	// when the self-check last read gkm's copy, and each group's last ack
	selfCheckedAt time.Time
	// when the hosted store's copy of the ReaderKey was read, while it holds a part of the repos
	hostedCheckedAt time.Time
	groupIdAckedAt  map[Id]time.Time
	// the api's storeMoves when the self-check last read gkm's copy, or when the upkeep began
	checkedStoreMoves int
	// whether the store the upkeep began at has said what it holds of this device, or took its key (readerKeyUnread)
	storeRead bool
	// a late ask asked for a key while none was named (CurrentReaderKeySha256)
	askWaits bool
	// checks of gkm's copy that CheckReaderKey asked for, and how many of them gkm has answered
	readerKeyChecksAsked    int
	readerKeyChecksAnswered int
	// the ReaderKey upload's retry between passes, nil while none is due
	readerKeyRetry *gkmReaderKeyRetry
	// passes finished
	passCount *MonitorValue[int]
	// ReaderKey tries between passes finished
	readerKeyRetryCount *MonitorValue[int]
}

// A running upkeep: a pass now, then every UpkeepInterval, at each resync and at each refill a hint asks for. It
// runs until ctx ends or Close.
func NewGkmUpkeep(ctx context.Context, args *GkmUpkeepArgs) (*GkmUpkeep, error) {
	self, err := newGkmUpkeep(ctx, args)
	if err != nil {
		return nil, err
	}
	go self.run()
	return self, nil
}

// The upkeep with no loop, which NewGkmUpkeep starts and a test drives pass by pass.
func newGkmUpkeep(ctx context.Context, args *GkmUpkeepArgs) (*GkmUpkeep, error) {
	if args == nil || args.Api == nil || args.Sign == nil || args.Secrets == nil || args.SidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: upkeep needs its sidecar, api, signer and keychain", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultGkmSettings()
	}
	if GkmReaderKeyLifetime < settings.ReaderKeyLifetime || settings.ReaderKeyLifetime <= settings.ReaderKeyReplaceAge {
		return nil, fmt.Errorf("%w: a ReaderKey lives at most %s and is replaced before it lapses", errInvalidSettings, GkmReaderKeyLifetime)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &GkmUpkeep{
		ctx:                 cancelCtx,
		cancel:              cancel,
		args:                args,
		settings:            settings,
		clock:               clockOrReal(args.Clock),
		log:                 loggerOrDefault(args.Log),
		done:                make(chan struct{}),
		passAsked:           NewMonitorValue(0),
		groupIdAckedAt:      map[Id]time.Time{},
		passCount:           NewMonitorValue(0),
		readerKeyRetryCount: NewMonitorValue(0),
	}
	self.checkedStoreMoves, _ = self.storeMoves()
	if args.Hints != nil {
		args.Hints.SetHandler(protocol.GkmHintKind_GKM_HINT_KEY_PACKAGES_LOW, func(ctx context.Context, wake *GkmHintWake) {
			self.RefillKeyPackages()
		})
		args.Hints.AddResync(func(ctx context.Context) {
			self.Refresh()
		})
	}
	return self, nil
}

// Requests an upkeep pass after auth or published key state changes.
func (self *GkmUpkeep) Refresh() {
	self.passAsked.Update(func(count int) int { return count + 1 })
}

// Has gkm's copy of this sidecar's ReaderKey read again now, whatever the day's check found, since gkm may have lost it.
// Must not block.
func (self *GkmUpkeep) CheckReaderKey() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.readerKeyChecksAsked += 1
	}()
	self.Refresh()
}

// Whether a check that CheckReaderKey asked for still waits for gkm's answer.
func (self *GkmUpkeep) readerKeyUnconfirmed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readerKeyChecksAnswered < self.readerKeyChecksAsked
}

// Whether the store the api reaches has still to say what it holds of this device's keys: it was just pointed at, or
// CheckReaderKey asked, or this upkeep began at it and it neither answered a check nor took a key since. A keychain that
// says a key went up names no store: a device that joined another builds an upkeep there that hears of no move.
func (self *GkmUpkeep) readerKeyUnread() bool {
	return self.readerKeyUnconfirmed() || self.storeMoved() || !self.beganStoreRead()
}

// Whether the store this upkeep began at answered a check, or took a key.
func (self *GkmUpkeep) beganStoreRead() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.storeRead
}

// Has the hint intake resync, whose syncs make the late asks that found no key to name (CurrentReaderKeySha256).
func (self *GkmUpkeep) resyncAsks() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.askWaits = false
	}()
	if self.args.Hints != nil {
		self.args.Hints.Resync()
	}
}

// resyncAsks where a late ask waits for the store's answer, once that is there.
func (self *GkmUpkeep) releaseAsks() {
	waits := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.askWaits
	}()
	if waits && !self.readerKeyUnread() {
		self.resyncAsks()
	}
}

// key-packages-low: a refill at the next pass, which this asks for now.
func (self *GkmUpkeep) RefillKeyPackages() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refillAsked = true
	}()
	self.Refresh()
}

// The loop: a pass, then wait for UpkeepInterval or an ask, trying a ReaderKey upload that failed again meanwhile as
// its retry comes due. No pass or retry starts once the upkeep has ended, an ask, a due pass or a due retry taken as it
// ended included, since either drops the lapsed ReaderKeys and mints the one due in the keychain before its upload
// meets the dead context, and an ended upkeep asks the clock for nothing.
func (self *GkmUpkeep) run() {
	defer close(self.done)
	// select takes any of its ready cases at random: a case taken as the upkeep ended reads as the end
	for self.ctx.Err() == nil {
		_, asked := self.passAsked.Get()
		passStoreMoves, _ := self.storeMoves()
		if !self.runItem(self.pass) || self.ctx.Err() != nil {
			// an upkeep that ended as the pass ran asks the clock for nothing
			return
		}
		passDue := self.clock.After(self.settings.UpkeepInterval)
		for waiting := true; waiting && self.ctx.Err() == nil; {
			retryDue, scopesChanged := self.readerKeyRetryWait()
			retry := false
			storeMoves, storeMoved := self.storeMoves()
			if storeMoves != passStoreMoves {
				// pointed at another store since the pass began: a pass looks at once whether it has this device's keys
				break
			}
			select {
			case <-self.ctx.Done():
			case <-asked:
				waiting = false
			case <-passDue:
				waiting = false
			case <-storeMoved:
				waiting = false
			case <-retryDue:
				retry = true
			case <-scopesChanged:
				retry = true
			}
			if retry && !self.runItem(self.retryReaderKey) {
				return
			}
		}
	}
}

// Runs one upkeep pass or ReaderKey retry under the app's current permission.
func (self *GkmUpkeep) runItem(run func(context.Context)) bool {
	release, err := self.args.beforeWork.begin(self.ctx)
	if err != nil {
		return false
	}
	defer release()
	run(self.ctx)
	return true
}

// What the loop waits on for the ReaderKey's next try between passes: retryDue fires once it is due, at the backoff's
// wait or a 429's Retry-After, whichever is longer. A try that found no scope to present, where the api can tell,
// waits on scopesChanged instead, which closes once the api's scopes change, and goes at once where a state gave it
// one since. Both nil while no try is due.
func (self *GkmUpkeep) readerKeyRetryWait() (retryDue <-chan time.Time, scopesChanged <-chan struct{}) {
	retry := func() *gkmReaderKeyRetry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.readerKeyRetry
	}()
	if retry == nil {
		return nil, nil
	}
	if scopes, ok := self.args.Api.(gkmUpkeepScopes); ok && retry.noScope {
		held, changed := scopes.accessScopes()
		if !held {
			return nil, changed
		}
		return self.clock.After(0), nil
	}
	return self.clock.After(max(retry.backoff, retry.retryAfter)), nil
}

// The api's storeMoves, zero with no channel for an api that cannot tell.
func (self *GkmUpkeep) storeMoves() (count int, changed <-chan struct{}) {
	if stores, ok := self.args.Api.(gkmUpkeepStores); ok {
		return stores.storeMoves()
	}
	return 0, nil
}

// Whether the api was pointed at another store since the self-check last read gkm's copy.
func (self *GkmUpkeep) storeMoved() bool {
	count, _ := self.storeMoves()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.checkedStoreMoves != count
}

// The ReaderKey step of a pass or a try between passes: at a store the api was just pointed at, or where CheckReaderKey
// asked, first the self-check that finds what it lacks, whose failure is the step's, so it is tried again as an upload
// is. The late asks an asked check held back go once the key stands.
func (self *GkmUpkeep) readerKeyStep(ctx context.Context, now time.Time) error {
	unconfirmed := self.readerKeyUnconfirmed()
	if unconfirmed || self.storeMoved() {
		if _, err := self.selfCheck(ctx, now); err != nil {
			return err
		}
	}
	if err := self.keepReaderKey(ctx, now); err != nil {
		return err
	}
	if unconfirmed {
		self.resyncAsks()
	}
	return nil
}

// The self-check where it is due, and the current key sent again where gkm holds it no more, since no holder seals to a
// sidecar gkm serves no key for and the next pass is an hour off. retries says that a failure is tried again between
// passes, as an upload is: the key sent again, and the first check at the store this upkeep began at. A day's check
// that gkm did not answer waits for the next pass.
func (self *GkmUpkeep) checkReaderKeyStep(ctx context.Context, now time.Time) (retries bool, returnErr error) {
	due, err := self.selfCheck(ctx, now)
	if err != nil {
		return !self.beganStoreRead(), err
	}
	if due {
		return true, self.keepReaderKey(ctx, now)
	}
	return false, nil
}

// One try of the ReaderKey step between passes, under passLock as a pass is, so one upload is in flight at most.
func (self *GkmUpkeep) retryReaderKey(ctx context.Context) {
	func() {
		self.passLock.Lock()
		defer self.passLock.Unlock()
		now := self.itemTime()
		unread := self.readerKeyUnconfirmed() || self.storeMoved()
		err := self.readerKeyStep(ctx, now)
		if err == nil && self.readerKeyUnread() {
			unread = true
			_, err = self.checkReaderKeyStep(ctx, now)
		}
		self.noteReaderKeyUpload(ctx, err)
		self.releaseAsks()
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[gkm] ReaderKey upkeep, tried again: %v", err)
		}
		if unread && !self.readerKeyUnread() {
			// the store was read: a pass brings it the KeyPackages and the acks
			self.Refresh()
		}
	}()
	self.readerKeyRetryCount.Update(func(count int) int { return count + 1 })
}

// Sets the ReaderKey's retry from how its step ended (the file header). None once it ended well, once ctx ended, for
// gkm's 400 or 401, which no try of the same bytes and token mends, and with ReaderKeyRetryWait non-positive; but a
// holder's 401 to a device that its store has yet to answer is tried again, since its gate may lag the log in which the
// device read its own admission (errGkmPeerRefused); else
// the backoff's next wait: ReaderKeyRetryWait after a step that ended well, ReaderKeyRetryFactor times the last wait
// after one that failed, up to ReaderKeyRetryMaxWait, so a pass does not start it over. A step that found no scope to
// present waits for the api's scopes only while the api holds none, so an api that holds one by now is tried again
// on the backoff and never in a loop with no wait.
func (self *GkmUpkeep) noteReaderKeyUpload(ctx context.Context, err error) {
	settings := self.settings
	refused := errors.Is(err, ErrGkmTokenRefused) && !(errors.Is(err, errGkmPeerRefused) && self.readerKeyUnread())
	retries := err != nil && ctx.Err() == nil && 0 < settings.ReaderKeyRetryWait &&
		!refused && !IsGkmStatus(err, http.StatusBadRequest)
	retryAfter := time.Duration(0)
	if gkmError, ok := GkmErrorOf(err); ok && gkmError.Status == http.StatusTooManyRequests {
		retryAfter = gkmError.RetryAfter
	}
	noScope := errors.Is(err, ErrGkmNoScope)
	if scopes, ok := self.args.Api.(gkmUpkeepScopes); ok && noScope {
		if held, _ := scopes.accessScopes(); held {
			noScope = false
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !retries {
		self.readerKeyRetry = nil
		return
	}
	backoff := settings.ReaderKeyRetryWait
	if previous := self.readerKeyRetry; previous != nil {
		maxWait := max(settings.ReaderKeyRetryMaxWait, settings.ReaderKeyRetryWait)
		// grown in floating point and held under the cap before it is a Duration again, so no factor overflows it
		grown := float64(previous.backoff) * max(1, settings.ReaderKeyRetryFactor)
		backoff = maxWait
		if grown < float64(maxWait) {
			backoff = time.Duration(grown)
		}
	}
	self.readerKeyRetry = &gkmReaderKeyRetry{backoff: backoff, retryAfter: retryAfter, noScope: noScope}
}

// How many passes have finished, and a channel that closes at the next: what a test waits on instead of sleeping.
func (self *GkmUpkeep) Passes() (count int, changed chan struct{}) {
	return self.passCount.Get()
}

// How many ReaderKey tries between passes have finished, and a channel that closes at the next: what a test waits on
// instead of sleeping, as with Passes.
func (self *GkmUpkeep) ReaderKeyRetries() (count int, changed chan struct{}) {
	return self.readerKeyRetryCount.Get()
}

// Ends the loop and waits for it.
func (self *GkmUpkeep) Close() {
	self.cancel()
	<-self.done
}

// The time a pass or a try goes by to its end, noting first whether it is api's: the item's own requests may set the
// clock right, and a clock set between the two leaves a right time that passes for one that may not be.
func (self *GkmUpkeep) itemTime() time.Time {
	self.clockRead = self.args.clockRead == nil || self.args.clockRead()
	return self.clock.Now()
}

// One pass: each step that is due, each on its own, so a failure waits for the next pass and blocks no other step.
func (self *GkmUpkeep) pass(ctx context.Context) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	defer self.passCount.Update(func(count int) int { return count + 1 })
	now := self.itemTime()
	err := self.readerKeyStep(ctx, now)
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm] ReaderKey upkeep: %v", err)
	}
	if self.readerKeyUnconfirmed() || self.storeMoved() {
		// the store did not answer: nothing goes there until a try between passes reads it
		self.noteReaderKeyUpload(ctx, err)
		return
	}
	retries, checkErr := self.checkReaderKeyStep(ctx, now)
	if checkErr != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm] ReaderKey self-check: %v", checkErr)
	}
	if err == nil && retries {
		err = checkErr
	}
	self.noteReaderKeyUpload(ctx, err)
	self.releaseAsks()
	refill := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		asked := self.refillAsked
		self.refillAsked = false
		return asked
	}()
	if err := self.keepKeyPackages(ctx, now, gkmUpkeepKeyPackagesRecord, refill); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm] KeyPackage upkeep: %v", err)
	}
	if hosted, ok := self.args.Api.(gkmUpkeepHosted); ok && hosted.hostedBeside() {
		hostedCtx := context.WithValue(ctx, gkmHostedKey{}, true)
		err := errors.Join(self.keepHostedReaderKey(hostedCtx, now),
			self.keepKeyPackages(hostedCtx, now, gkmUpkeepHostedKeyPackagesRecord, refill))
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[gkm] upkeep at the hosted store: %v", err)
		}
	}
	self.ack(ctx, now)
}

// Every ReaderKey record, oldest signing first. A record that does not decode is erased: it can open nothing.
func (self *GkmUpkeep) readerKeyRecords() ([]*gkmReaderKeyRecord, error) {
	names, err := self.args.Secrets.List(gkmUpkeepReaderKeyPrefix)
	if err != nil {
		return nil, err
	}
	records := []*gkmReaderKeyRecord{}
	for _, name := range names {
		encoded, err := self.args.Secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		record, err := decodeGkmReaderKeyRecord(encoded, self.settings.ReaderKeySignedMaxByteCount)
		clear(encoded)
		if err != nil {
			self.log.Warningf("[gkm] erasing a ReaderKey record that does not decode")
			if err := self.args.Secrets.Delete(name); err != nil {
				return nil, err
			}
			continue
		}
		records = append(records, record)
	}
	slices.SortStableFunc(records, func(a *gkmReaderKeyRecord, b *gkmReaderKeyRecord) int {
		return a.signedAt.Compare(b.signedAt)
	})
	return records, nil
}

// Erases the private seeds records read, once a step is done with them: the keychain keeps them, not memory.
func clearGkmReaderKeySeeds(records []*gkmReaderKeyRecord) {
	for _, record := range records {
		clear(record.seed)
	}
}

// Writes a record that upkeep can decode again under the same settings.
func (self *GkmUpkeep) putReaderKeyRecord(record *gkmReaderKeyRecord) error {
	maxByteCount := min(uint64(max(0, self.settings.ReaderKeySignedMaxByteCount)), math.MaxUint32)
	if maxByteCount < uint64(len(record.signed)) {
		return fmt.Errorf("%w: a ReaderKey record's Signed is %d bytes, limit %d", ErrGkmMalformed, len(record.signed), maxByteCount)
	}
	encoded := record.encode()
	defer clear(encoded)
	return self.args.Secrets.Put(gkmReaderKeyRecordName(record.keySha256), encoded)
}

// The ReaderKey steps: erase what is 30 days past its not_after and not held (GkmUpkeepArgs.Held), sign a fresh pair
// when the current one is 6 days old or there is none, and upload the current one until gkm has it. A clock that no
// answer of api's has set erases only where gkm took a key signed near what it shows: one that starts a year ahead
// would erase the key that every delivery is sealed to.
func (self *GkmUpkeep) keepReaderKey(ctx context.Context, now time.Time) error {
	records, err := self.readerKeyRecords()
	if err != nil {
		return err
	}
	defer clearGkmReaderKeySeeds(records)
	erases := self.clockRead || slices.ContainsFunc(records, func(record *gkmReaderKeyRecord) bool {
		return record.uploaded && now.Sub(record.signedAt).Abs() < self.settings.ReaderKeyReplaceAge
	})
	kept := []*gkmReaderKeyRecord{}
	for _, record := range records {
		if erases && !now.Before(record.notAfter.Add(self.settings.ReaderKeyKeepAfterNotAfter)) && !self.held(record.keySha256) {
			if err := self.args.Secrets.Delete(gkmReaderKeyRecordName(record.keySha256)); err != nil {
				return err
			}
			continue
		}
		kept = append(kept, record)
	}
	current := self.currentReaderKey(kept, now)
	if current == nil || !now.Before(current.signedAt.Add(self.settings.ReaderKeyReplaceAge)) {
		current, err = self.newReaderKey(now)
		if err != nil {
			return err
		}
		defer clear(current.seed)
	}
	if current.uploaded {
		return nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(current.signed, signed); err != nil {
		return err
	}
	if err := self.args.Api.UploadReaderKey(ctx, signed); err != nil {
		// tried again between passes (noteReaderKeyUpload): a parked device's until its lift, a second within 24 h
		// after its day, and one that went before gkm loaded the network's state, or before a state gave this device a
		// scope, within seconds
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.storeRead = true
	}()
	for _, record := range kept {
		if record.signedAt.After(current.signedAt) {
			// passed over, and gkm serves this pair by now: that one is no newer once its date comes either
			record.signedAt = time.UnixMilli(0)
			if err := self.putReaderKeyRecord(record); err != nil {
				return err
			}
		}
	}
	current.uploaded = true
	if err := self.putReaderKeyRecord(current); err != nil {
		return err
	}
	// A joining device may have asked before it had a ReaderKey. Retry its config wrap now the
	// published digest and its private key are durable.
	if self.args.CreateKeyPackage == nil {
		self.resyncAsks()
	}
	return nil
}

// The newest of records, oldest signing first, that this device signed by now, nil for none: one signed while its clock
// ran ahead is passed over, its private key kept for what may have been sealed to it. gkm takes none signed that far
// ahead, so until an answer of api's has set the clock, one that went up says that the clock runs behind, and stands.
func (self *GkmUpkeep) currentReaderKey(records []*gkmReaderKeyRecord, now time.Time) *gkmReaderKeyRecord {
	for _, record := range slices.Backward(records) {
		if !gkmKeptAhead(record.signedAt, now) || record.uploaded && !self.clockRead {
			return record
		}
	}
	return nil
}

// Whether at, a time this device wrote down, lies further past now than gkm's skew: its clock ran ahead then.
func gkmKeptAhead(at time.Time, now time.Time) bool {
	return at.After(now.Add(GkmClockSkew))
}

// Whether what was last done at a kept time is due again, wait later: never done, or done while the clock ran ahead,
// included.
func gkmDueAgain(at time.Time, wait time.Duration, now time.Time) bool {
	return at.IsZero() || !now.Before(at.Add(wait)) || gkmKeptAhead(at, now)
}

// Whether args.Held keeps a ReaderKey past its time: where it says so, and where it cannot say.
func (self *GkmUpkeep) held(keySha256 []byte) bool {
	if self.args.Held == nil {
		return false
	}
	held, err := self.args.Held(keySha256)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm] a ReaderKey's hold did not answer, so the key is kept: %v", err)
		}
		return true
	}
	return held
}

// A fresh X-Wing pair signed now, valid ReaderKeyLifetime, its private key in the keychain before anything sends it
// (D-KEYS-25).
func (self *GkmUpkeep) newReaderKey(now time.Time) (*gkmReaderKeyRecord, error) {
	signed, privateKey, err := NewGkmReaderKey(self.args.SidecarId, now, now.Add(self.settings.ReaderKeyLifetime), self.args.Sign)
	if err != nil {
		return nil, err
	}
	seed, err := privateKey.Bytes()
	if err != nil {
		return nil, err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	body := &protocol.ReaderKey{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, err
	}
	keySha256 := sha256.Sum256(body.GetXwingPublicKey())
	record := &gkmReaderKeyRecord{
		signedAt:  now,
		notAfter:  time.UnixMilli(body.GetNotAfter()),
		seed:      bytes.Clone(seed),
		signed:    signedBytes,
		keySha256: keySha256[:],
	}
	if err := self.putReaderKeyRecord(record); err != nil {
		clear(record.seed)
		return nil, err
	}
	return record, nil
}

// The digest of the newest uploaded ReaderKey that remains valid at this device's clock. None while the store has still
// to say what it holds of this device's keys (readerKeyUnread), whose answer has the asks made again.
func (self *GkmUpkeep) CurrentReaderKeySha256() []byte {
	if self.readerKeyUnread() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.askWaits = true
		}()
		// looked at again once the ask is noted: an answer that came between has found none to release
		if self.readerKeyUnread() {
			return nil
		}
	}
	records, err := self.readerKeyRecords()
	if err != nil {
		return nil
	}
	defer clearGkmReaderKeySeeds(records)
	now := self.clock.Now()
	for i := len(records) - 1; i >= 0; i-- {
		if record := records[i]; record.uploaded && now.Before(record.notAfter) {
			return bytes.Clone(record.keySha256)
		}
	}
	return nil
}

// The private key of a ReaderKey this sidecar signed, by its key's digest, while its record is kept: what opens a
// ReaderWrap sealed to it (KEYS-M2-22). ErrGkmKeyMissing once it is erased or for a key this sidecar never signed.
func (self *GkmUpkeep) ReaderPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	if len(keySha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a key digest of %d bytes", ErrGkmMalformed, len(keySha256))
	}
	encoded, err := self.args.Secrets.Get(gkmReaderKeyRecordName(keySha256))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrGkmKeyMissing
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	record, err := decodeGkmReaderKeyRecord(encoded, self.settings.ReaderKeySignedMaxByteCount)
	if err != nil {
		return nil, err
	}
	defer clear(record.seed)
	return LoadGkmReaderKey(record.seed)
}

// Once a SelfCheckInterval, and where CheckReaderKey asked: reads gkm's copy of this sidecar's ReaderKey. An unexpired key it never signed raises
// key_changed with the foreign digest; a key of its own that is not the current one, or none, sends the current one
// again at the next pass.
func (self *GkmUpkeep) selfCheck(ctx context.Context, now time.Time) (uploadDue bool, returnErr error) {
	storeMoves, _ := self.storeMoves()
	checksAsked := 0
	due, moved := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		moved := self.checkedStoreMoves != storeMoves
		checksAsked = self.readerKeyChecksAsked
		return moved || self.readerKeyChecksAnswered < checksAsked || gkmDueAgain(self.selfCheckedAt, self.settings.ReaderKeySelfCheckInterval, now), moved
	}()
	if !due {
		return false, nil
	}
	served, err := self.args.Api.ReaderKey(ctx, self.args.SidecarId)
	if err != nil {
		return false, err
	}
	// not before the keychain says what the answer means: one that fails there leaves the store unread, and the check due
	defer func() {
		if returnErr != nil && !errors.Is(returnErr, ErrGkmMalformed) {
			return
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.selfCheckedAt = now
		self.checkedStoreMoves = storeMoves
		self.storeRead = true
		self.readerKeyChecksAnswered = checksAsked
		if moved {
			clear(self.groupIdAckedAt)
		}
	}()
	records, err := self.readerKeyRecords()
	if err != nil {
		return false, err
	}
	defer clearGkmReaderKeySeeds(records)
	current := self.currentReaderKey(records, now)
	if current == nil {
		// the ReaderKey step signs one, which goes up as a first does
		return false, nil
	}
	if served == nil {
		if current.uploaded || moved {
			if err := self.args.Secrets.Delete(gkmUpkeepKeyPackagesRecord); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
				return false, err
			}
		}
		return self.markNotUploaded(current)
	}
	body := &protocol.ReaderKey{}
	if err := proto.Unmarshal(served.GetBody(), body); err != nil {
		return false, fmt.Errorf("%w: gkm serves a ReaderKey that does not parse", ErrGkmMalformed)
	}
	servedSha256 := sha256.Sum256(body.GetXwingPublicKey())
	for _, record := range records {
		if bytes.Equal(record.keySha256, servedSha256[:]) {
			if record != current {
				return self.markNotUploaded(current)
			}
			return false, nil
		}
	}
	if now.UnixMilli() < body.GetNotAfter() {
		// a key someone holding this sidecar's identity key signed, and not this keychain: an active clone (§10.5)
		sidecarId := self.args.SidecarId
		if self.args.Emit != nil {
			self.args.Emit(SidecarEvent{
				Kind:      SidecarEventKeyChanged,
				SidecarId: &sidecarId,
				Evidence:  [2][]byte{bytes.Clone(servedSha256[:]), nil},
			})
		}
		return false, nil
	}
	// a lapsed key of its own long erased: the current one goes up again
	return self.markNotUploaded(current)
}

// Once a SelfCheckInterval: sends the current ReaderKey to the hosted store, where that has another or none.
func (self *GkmUpkeep) keepHostedReaderKey(ctx context.Context, now time.Time) error {
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return gkmDueAgain(self.hostedCheckedAt, self.settings.ReaderKeySelfCheckInterval, now)
	}()
	if !due {
		return nil
	}
	records, err := self.readerKeyRecords()
	if err != nil {
		return err
	}
	defer clearGkmReaderKeySeeds(records)
	if len(records) == 0 || !records[len(records)-1].uploaded {
		return nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(records[len(records)-1].signed, signed); err != nil {
		return err
	}
	served, err := self.args.Api.ReaderKey(ctx, self.args.SidecarId)
	if err != nil {
		return err
	}
	if !bytes.Equal(served.GetBody(), signed.GetBody()) {
		if err := self.args.Api.UploadReaderKey(ctx, signed); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hostedCheckedAt = now
	return nil
}

// Has keepReaderKey upload a record again, at once where due says so and with the next pass wherever it fails. A record
// that never went up has its own retry (noteReaderKeyUpload).
func (self *GkmUpkeep) markNotUploaded(record *gkmReaderKeyRecord) (due bool, returnErr error) {
	if !record.uploaded {
		return false, nil
	}
	record.uploaded = false
	return true, self.putReaderKeyRecord(record)
}

// The KeyPackage steps, for a member device that is not waiting to anchor. One-time KeyPackages go up as a full set
// at first and once every one uploaded has lapsed, KeyPackageRenewAge after the last upload, since gkm's
// key-packages-low hints come only with claims; at a hint's ask, what brings gkm back to the full count. A new
// last-resort goes up KeyPackageLastResortRenewAge after the last, well inside its 90 days, so one is always valid.
// gkm refuses one-time KeyPackages past its count with 429: a hint's refill then waits for the next hint, a
// renewal is tried again KeyPackageRetryInterval later, and a last-resort due with it goes up alone. recordName is
// where the times of ctx's store are kept.
func (self *GkmUpkeep) keepKeyPackages(ctx context.Context, now time.Time, recordName string, refill bool) error {
	if self.args.CreateKeyPackage == nil || self.args.Role == nil {
		return nil
	}
	role := self.args.Role()
	if !role.MemberDevice || role.AwaitingAnchor {
		return nil
	}
	times := &gkmKeyPackageTimes{}
	encoded, err := self.args.Secrets.Get(recordName)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
	case err != nil:
		return err
	default:
		times, err = decodeGkmKeyPackageTimes(encoded)
		if err != nil {
			return err
		}
	}
	// gkm takes no KeyPackage from ahead of its clock, so a time ahead of a clock that no answer of api's has set says
	// that the clock runs behind, and a full set made for it would be refused, and tried again every hour
	dueAgain := func(at time.Time, wait time.Duration) bool {
		return gkmDueAgain(at, wait, now) && (self.clockRead || !gkmKeptAhead(at, now))
	}
	oneTimeCount := 0
	renewal := dueAgain(times.refilledAt, self.settings.KeyPackageRenewAge)
	switch {
	case renewal:
		oneTimeCount = self.settings.KeyPackageCount
	case refill:
		// gkm hinted that fewer than KeyPackageLowCount remain: what brings it back to the full count
		oneTimeCount = self.settings.KeyPackageCount - self.settings.KeyPackageLowCount + 1
	}
	lastResort := dueAgain(times.lastResortAt, self.settings.KeyPackageLastResortRenewAge) ||
		times.lastResortAt.Before(role.LastResortJoinedAt)
	if oneTimeCount == 0 && !lastResort {
		return nil
	}
	keyPackages := [][]byte{}
	for i := 0; i < oneTimeCount; i += 1 {
		keyPackage, err := self.args.CreateKeyPackage(false)
		if err != nil {
			return err
		}
		keyPackages = append(keyPackages, keyPackage.Encoded)
	}
	if lastResort {
		keyPackage, err := self.args.CreateKeyPackage(true)
		if err != nil {
			return err
		}
		keyPackages = append(keyPackages, keyPackage.Encoded)
	}
	err = self.args.Api.UploadKeyPackages(ctx, keyPackages)
	if IsGkmStatus(err, http.StatusTooManyRequests) && oneTimeCount != 0 {
		// gkm holds its count of one-time KeyPackages
		if renewal {
			times.refilledAt = now.Add(self.settings.KeyPackageRetryInterval - self.settings.KeyPackageRenewAge)
		}
		oneTimeCount = 0
		err = nil
		if lastResort {
			err = self.args.Api.UploadKeyPackages(ctx, keyPackages[len(keyPackages)-1:])
		}
	}
	if err != nil {
		return err
	}
	if oneTimeCount != 0 {
		times.refilledAt = now
	}
	if lastResort {
		times.lastResortAt = now
	}
	return self.args.Secrets.Put(recordName, times.encode())
}

// Acks each group at most once an AckInterval with its newest applied epoch (§10.6's ack row). A failed ack is
// tried at the next pass.
func (self *GkmUpkeep) ack(ctx context.Context, now time.Time) {
	if self.args.AckGroups == nil {
		return
	}
	for _, group := range self.args.AckGroups() {
		due := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return gkmDueAgain(self.groupIdAckedAt[group.GroupId], self.settings.AckInterval, now)
		}()
		if !due {
			continue
		}
		if err := self.args.Api.Ack(ctx, group.RepoId, group.GroupId, group.Epoch); err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[gkm] an ack failed: %v", err)
			}
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.groupIdAckedAt[group.GroupId] = now
		}()
	}
}

// The namespace of keychain.ur gkm's upkeep keeps its ReaderKeys and KeyPackage times under (§5.9).
const gkmUpkeepSecretsNamespace = "gkm"

// The args GkmUpkeep takes from this Sidecar: its sidecar_id, Sign, its network's keychain under gkm's namespace,
// the registered holds, events, the clock, the log and settings.Gkm, with api and hints. What only MLS and the
// verified state know, a KeyPackage's making, the device's role and the groups to ack, the caller sets: KEYS-M2-22 and
// KEYS-M2-23 as they land, and until then no KeyPackage goes up and no group is acked.
func (self *Sidecar) GkmUpkeepArgs(api GkmUpkeepApi, hints *GkmHints) (*GkmUpkeepArgs, error) {
	networkId := self.enrolledNetworkId()
	identity := self.currentIdentity()
	if networkId == nil || identity == nil {
		return nil, fmt.Errorf("%w: gkm needs an enrolled network", errInvalidSettings)
	}
	return &GkmUpkeepArgs{
		SidecarId:  identity.SidecarId,
		Api:        api,
		Sign:       self.Sign,
		Secrets:    self.instance.secrets(*networkId, gkmUpkeepSecretsNamespace),
		Hints:      hints,
		Held:       self.gkmReaderKeyHeld,
		Emit:       self.emitEvent,
		Settings:   self.settings.Gkm,
		Clock:      self.statementClock(),
		Log:        self.log,
		clockRead:  self.statementClockRead,
		beforeWork: self.awaitWorkItem,
	}, nil
}
