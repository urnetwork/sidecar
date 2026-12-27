//go:build !ios_extension && !sidecar_http

// A device's ask for its entries, and the keeper that answers asks (DESIGN-COMPUTE §25.6's row, Q-CONN-15, as the owner's
// simplification QD-1659 amends it: every value is held by every consented device of its owner; CONN-M13-01). A device
// that holds no entry of a value its member's record holds, a new device or one whose entry names a ReaderKey it no
// longer keeps, cannot open the value, and no one but a device that holds it can seal it one. So it asks (a read_only
// device, which writes nothing, cannot):
//
//	seal_asks/<sidecar id, 32 hex>.json   DeviceSealAsk v1 {format, sidecar_id, platform, reader_key_sha256,
//	                                      asked_at_ms}, one file a device, versionless where the network's format 2
//	                                      admits it, written by the asker and removed once answered
//
// An ask is its device's own word only where the push that wrote it is that device's: the verified head names the
// sidecar that signed it, and an ask another device wrote in its name is never answered but removed, the device it
// names writing its own over it where it still needs an entry. So no device asks for another.
//
// DeviceSealKeeper runs on every member device, at each sync (DeviceSealSettings.SyncInterval) and when poked. Its syncs
// fall due on SyncInterval's grid from its start, each wait set for its instant (ClockAfterAt) rather than for an
// interval after a sync ends, so its waits stand at the same instants on any clock however long a sync takes. On a fake
// clock a schedule moves, a wait set as a slow sync ended would stand wherever the clock was passing then, and could
// sit on the instant a schedule waits for another component to reach (FS-17's HeadCheck waits). A sync that overran
// instants of the grid skips them. For each
// of the member's own secret repos that holds a record of a registered kind (registerDeviceSealRecordKind: a
// connection's connection.json, a calendar link's link.json), for each DeviceSealedSecret the record holds:
//
//   - drops the entries of devices no longer consented for the owner, a revoked device's, a withdrawn consent's and
//     a stopped enclave incarnation's, which open for no one of the member's; and this device's own where the key it
//     names is erased. No entry of a consented device is dropped for its age: its device keeps the key's private half
//     while the entry is sealed to it (below);
//   - where this device holds an entry: re-seals it to its newest ReaderKey when it is sealed to an older one, and
//     seals one for each consented asker, whatever its platform, since a device holds every value though it uses only
//     those its platform serves (QD-1659), to the ReaderKey gkm serves for the asker, checked against its admitted
//     identity key, never to a device the owner has not consented, a Team's audit reader or a tagged sidecar;
//   - removes the asks it answered, those of devices no longer consented, those of a record that holds no value, and
//     those another device wrote in an asker's name;
//   - where this device holds no entry that opens of a value of the record, writes its own ask, naming its newest
//     ReaderKey, and removes it once answered.
//
// All of a repo's changes go in one push, each path held to the version this sync read (EvsPathWrite.IfVersion, an
// EXACT_HEAD push; DESIGN §11.7, §11.8): a lost race reads the repo again and decides again, up to WriteRetryCount
// times, so two devices re-sealing at once lose neither entry and no ask is removed over a newer one. A read_only
// device writes nothing. The record's versioning is kept as its writer set it; an ask is versionless where format 2
// admits it.
//
// The hold (§25.6: a device "keeps a ReaderKey's private half while an entry is sealed to it"): each sync records,
// in the seal's namespace of the network's keychain (deviceSealHoldRecordName), the SHA-256s of this device's
// ReaderKeys its entries stand sealed to, and gkm's upkeep keeps each of those keys past ReaderKeyKeepAfterNotAfter
// (GkmUpkeepArgs.Held, through registerGkmReaderKeyHold), so an entry not yet re-sealed, as on a device back after
// weeks away whose upkeep runs before its first sync, still opens. A full sync that read every repo replaces the
// record; any other sync only adds to it, so a repo it could not read keeps the keys it held. A repo that can hold no
// record (connectionRepoHoldsNone) counts as read, or one that nobody makes any more would keep every old key for good.
// The record names only keys this device still keeps.
//
// The value is opened only where the sync has work for it, and held for that repo's step alone. Barriers:
// oauth_seal.write.before and .after around each conditional write, keyed by the repo's id. Safe for concurrent use:
// syncLock makes one sync at a time across its I/O.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The ask's names: identifiers, which change only with the format.
const (
	// The directory every ask is a file of.
	deviceSealAskDirectory = "seal_asks"
	// An ask file's name after its sidecar id's hex.
	deviceSealAskSuffix = ".json"
	// DeviceSealAsk's format.
	deviceSealAskFormat uint32 = 1
	// The keeper's component name (compute_sidecar.go).
	deviceSealComponentName = "device-seal"
	// The seal's namespace of the network's keychain (§5.9).
	deviceSealSecretsNamespace = "device-seal"
	// The hold record there: its version byte, then each held key's SHA-256, ascending, each once.
	deviceSealHoldRecordName         = "holds"
	deviceSealHoldRecordVersion byte = 1
)

// A write held to the versions it read lost to another device's write.
var errDeviceSealConflict = errors.New("device seal: the repo moved since it was read")

// The hold record secrets keeps: none where it holds no record. A record that does not decode is an error, so its
// keys stay held, since no one can say which entries they serve.
func readDeviceSealHolds(secrets SidecarSecrets) ([][]byte, error) {
	encoded, err := secrets.Get(deviceSealHoldRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return [][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(encoded) < 1 || encoded[0] != deviceSealHoldRecordVersion || (len(encoded)-1)%sha256.Size != 0 {
		return nil, fmt.Errorf("%w: a hold record of %d bytes", errDeviceSealFormat, len(encoded))
	}
	holds := [][]byte{}
	for offset := 1; offset < len(encoded); offset += sha256.Size {
		holds = append(holds, bytes.Clone(encoded[offset:offset+sha256.Size]))
	}
	return holds, nil
}

// Writes holds as the record secrets keeps, sorted and each once; a digest of another size is refused.
func writeDeviceSealHolds(secrets SidecarSecrets, holds [][]byte) error {
	sorted := slices.Clone(holds)
	slices.SortFunc(sorted, bytes.Compare)
	sorted = slices.CompactFunc(sorted, bytes.Equal)
	encoded := []byte{deviceSealHoldRecordVersion}
	for _, held := range sorted {
		if len(held) != sha256.Size {
			return fmt.Errorf("%w: a held key digest of %d bytes", errDeviceSealFormat, len(held))
		}
		encoded = append(encoded, held...)
	}
	return secrets.Put(deviceSealHoldRecordName, encoded)
}

// Whether holds names keySha256.
func deviceSealHolds(holds [][]byte, keySha256 []byte) bool {
	return slices.ContainsFunc(holds, func(held []byte) bool { return bytes.Equal(held, keySha256) })
}

// One device's ask for its entries in one repo: seal_asks/<sidecar id hex>.json. Clear fields name the device by its
// sidecar id, which the repo's readers see in its entries anyway, its platform and its ReaderKey's hash.
type DeviceSealAsk struct {
	// deviceSealAskFormat.
	Format    uint32 `json:"format"`
	SidecarId Id     `json:"sidecar_id"`
	// The device's own word: desktop, ios or android.
	Platform DeviceSealPlatform `json:"platform"`
	// The SHA-256 of its newest ReaderKey, 64 lowercase hex: the key it asks to be sealed to.
	ReaderKeySha256 string `json:"reader_key_sha256"`
	// When it asked, in Unix milliseconds by its clock.
	AskedAtMs int64 `json:"asked_at_ms"`
}

// The path of sidecarId's ask in its repo.
func DeviceSealAskPath(sidecarId Id) string {
	return deviceSealAskDirectory + "/" + hex.EncodeToString(sidecarId[:]) + deviceSealAskSuffix
}

// The ask in content, held to its format and to the file name it was read from: the format, the sidecar id the name
// gives, a device's platform, a key's 64 hex and a time.
func parseDeviceSealAsk(content []byte, name string) (*DeviceSealAsk, error) {
	ask := &DeviceSealAsk{}
	if err := json.Unmarshal(content, ask); err != nil {
		return nil, fmt.Errorf("%w: an ask that does not parse", errDeviceSealFormat)
	}
	switch {
	case ask.Format != deviceSealAskFormat:
		return nil, fmt.Errorf("%w: an ask of format %d", errDeviceSealFormat, ask.Format)
	case ask.SidecarId == (Id{}) || DeviceSealAskPath(ask.SidecarId) != deviceSealAskDirectory+"/"+name:
		return nil, fmt.Errorf("%w: an ask that names another device than its file", errDeviceSealFormat)
	case !ask.Platform.deviceValid():
		return nil, fmt.Errorf("%w: an ask naming no device's platform", errDeviceSealFormat)
	case !deviceSealKeyHexValid(ask.ReaderKeySha256):
		return nil, fmt.Errorf("%w: an ask whose key is not 64 lowercase hex", errDeviceSealFormat)
	case ask.AskedAtMs <= 0:
		return nil, fmt.Errorf("%w: an ask with no time", errDeviceSealFormat)
	}
	return ask, nil
}

// One kind of record a secret repo holds whose credentials are DeviceSealedSecrets: its one file and how to read and
// write it. Its owner's file registers it (a connection's connection.json, CONN-M13-04; a calendar link's link.json,
// MAILCAL-M13-01), so the keeper keeps each kind's entries without knowing its fields. A keeper writes the record back
// whole, so a kind's Parse refuses a record of a format it does not know, and its Marshal keeps every field Parse read:
// a device on an older build must never drop a newer one's fields.
type DeviceSealRecordKind struct {
	// The record's one file in its repo.
	FileName string
	// The record in content, every DeviceSealedSecret it holds reachable for change through SealedSecrets. An error
	// refuses the record, which the keeper then leaves alone.
	Parse func(content []byte) (DeviceSealRecord, error)
	// Fewer devices than the seal's own rule lets have the record's values, by a sealer whose host refuses the others:
	// a person's own provider key goes to an enclave only by its switch (provider_key_seal.go). Nil for the seal's own rule.
	Scope func(base *DeviceSealer) *DeviceSealer
}

// One record a kind parsed.
type DeviceSealRecord interface {
	// Every sealed value the record holds, as pointers into it: what the keeper changes in place.
	SealedSecrets() []*DeviceSealedSecret
	// The record's bytes as it stands, which the keeper writes.
	Marshal() ([]byte, error)
}

// A record that keeps which devices of its person held its value and no longer may. A keeper tells it here, before it
// writes the record: of such a device whose entry it drops, and of the one that wrote the record as the keeper read it,
// since that one may have taken its own entry out with its last write.
type deviceSealFormerRecord interface {
	formerHolder(holder Id)
}

// Every registered kind, in registration order. Written only during the package's init, so read without a lock after.
var deviceSealRecordKinds = []*DeviceSealRecordKind{}

// Registers a kind, from an init function in its owner's file. A kind with no file name or parser, or a file name
// registered twice, is a build error, which panics.
func registerDeviceSealRecordKind(kind *DeviceSealRecordKind) {
	if kind == nil || kind.FileName == "" || kind.Parse == nil || strings.HasPrefix(kind.FileName, deviceSealAskDirectory+"/") ||
		slices.ContainsFunc(deviceSealRecordKinds, func(registered *DeviceSealRecordKind) bool { return registered.FileName == kind.FileName }) {
		panic("a sealed record kind registered twice or without a file and a parser")
	}
	deviceSealRecordKinds = append(deviceSealRecordKinds, kind)
}

// One path of a keeper's push.
type deviceSealWrite struct {
	Path string
	// Nil with Remove.
	Content []byte
	Remove  bool
	// The path version the sync read, 0 for a path it read as absent.
	IfVersion uint64
	// Versionless where format 2 admits it (an ask); else the standing version's setting is kept (a record).
	Versionless bool
}

// One file of a repo as a keeper read it.
type deviceSealFile struct {
	Content []byte
	// The path version that stands.
	Version uint64
	// The sidecar that signed the push that wrote that version, as the verified head names it.
	SignerSidecarId Id
	// The verified head that served the record, to which the keeper binds its signed write.
	head evsSecretWriteHead
}

// What the keeper reads and writes of the member's repos in evs. A test fakes it. Safe for concurrent use.
type deviceSealStore interface {
	// memberId's own secret repos in the verified state, deleted ones left out, sorted by id.
	secretRepos(memberId Id) ([]Id, error)
	// A file of repoId as it stands, nil where none does; errDeviceSealFormat for one longer than maxByteCount.
	readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error)
	// The file names of a directory, sorted; none where it does not stand.
	listFiles(ctx context.Context, repoId Id, directory string) ([]string, error)
	// One push of writes, each held to its IfVersion. The keeper also passes the record's verified head.
	// errDeviceSealConflict where another write landed between.
	write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error
}

// What one repo's sync did.
type DeviceSealRepoSync struct {
	// The kind of record the repo holds; empty where it holds none the keeper keeps.
	FileName string
	// The devices an entry was sealed for, askers answered.
	Sealed []Id
	// This device's own entries re-sealed to its newest ReaderKey.
	Resealed int
	// Entries dropped: of devices no longer consented, and this device's own on a key it erased.
	Dropped int
	// Asks removed: answered, of a device no longer consented, of a record that holds no value, written by another
	// device than the one each names, or this device's own once it needs none.
	AsksRemoved int
	// Whether this device wrote its own ask.
	Asked bool
	// Whether the sync wrote, and how many of its writes lost to another device's first.
	Wrote     bool
	Conflicts int
	// The SHA-256s of this device's ReaderKeys its entries in the repo stand sealed to after the sync: as written, or
	// as read where nothing was written. What the hold keeps.
	Held [][]byte

	// whether Held is known: false where the sync ended before it read the record
	heldKnown bool
}

// What builds a DeviceSealKeeper.
type deviceSealKeeperArgs struct {
	Sealer *DeviceSealer
	Store  deviceSealStore
	// The kinds it keeps: the registered ones on a Sidecar.
	Kinds    []*DeviceSealRecordKind
	Settings *DeviceSealSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// The keeper's lifetime: its loop syncs until it ends. Nil runs no loop, and a test calls Sync.
	Ctx context.Context
}

// The keeper on one device: see the file header.
type DeviceSealKeeper struct {
	sealer   *DeviceSealer
	store    deviceSealStore
	kinds    []*DeviceSealRecordKind
	settings *DeviceSealSettings
	clock    Clock
	log      Logger

	ctx    context.Context
	cancel context.CancelFunc
	// Closed once the loop has returned; nil where none runs.
	done chan struct{}
	// A sync asked for; holds one at most.
	pokes chan struct{}

	// one sync at a time, held across its I/O
	syncLock sync.Mutex
}

// A keeper over args, its loop started where args.Ctx is set.
func newDeviceSealKeeper(args *deviceSealKeeperArgs) (*DeviceSealKeeper, error) {
	if args == nil || args.Sealer == nil || args.Store == nil {
		return nil, errors.New("device seal keeper: a sealer and a store")
	}
	settings := args.Settings
	if settings == nil {
		settings = args.Sealer.settings
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	keeper := &DeviceSealKeeper{
		sealer:   args.Sealer,
		store:    args.Store,
		kinds:    slices.Clone(args.Kinds),
		settings: settings,
		clock:    clockOrReal(args.Clock),
		log:      log,
		pokes:    make(chan struct{}, 1),
	}
	if args.Ctx != nil {
		keeper.ctx, keeper.cancel = context.WithCancel(args.Ctx)
		keeper.done = make(chan struct{})
		// read here rather than on the loop's goroutine, which may start as a fake clock is moved
		go keeper.run(keeper.clock.Now())
	}
	return keeper, nil
}

// The seal this keeper keeps with, which a store of connections or calendar links seals and opens its values with.
func (self *DeviceSealKeeper) Sealer() *DeviceSealer {
	return self.sealer
}

// Asks the loop for a sync soon, as a store does after writing a record. Never blocks.
func (self *DeviceSealKeeper) Poke() {
	select {
	case self.pokes <- struct{}{}:
	default:
	}
}

// Ends the loop and waits for it.
func (self *DeviceSealKeeper) Close() {
	if self.cancel == nil {
		return
	}
	self.cancel()
	<-self.done
}

// Syncs at once, then at each instant of SyncInterval's grid from start and at each poke, until the keeper's ctx ends.
// One wait stands at a time: a poked sync keeps the wait for the instant due, and a sync that ended past it, or past
// more, waits for the next instant still to come.
func (self *DeviceSealKeeper) run(start time.Time) {
	defer close(self.done)
	due := start
	var interval <-chan time.Time
	for {
		if err := self.Sync(self.ctx); err != nil && self.ctx.Err() == nil && self.log.V(1).Enabled() {
			self.log.Infof("[seal]sync: %v", err)
		}
		if syncInterval := self.settings.SyncInterval; 0 < syncInterval && interval == nil {
			if now := self.clock.Now(); !due.After(now) {
				due = due.Add((now.Sub(due)/syncInterval + 1) * syncInterval)
			}
			interval = ClockAfterAt(self.clock, due)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-interval:
			interval = nil
		case <-self.pokes:
		}
	}
}

// One sync of the member's own secret repos, at most RepoScanMaxCount of them in id order: see the file header.
// Nothing where no kind is registered, for a sidecar that is no consented device of a member, a tagged sidecar among
// them, and before this device holds an identity. A repo's failure leaves the others' work standing and is joined
// into the error.
func (self *DeviceSealKeeper) Sync(ctx context.Context) error {
	if len(self.kinds) == 0 {
		return nil
	}
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	// Enumeration grants no access to entries. A page may ask only for
	// plans, as syncRepoOnce checks after parsing each file.
	enumerate := planSealer(ctx, self.sealer)
	me, err := enumerate.host.self()
	if sidecarEnrolledPageLeg && errors.Is(err, ErrDeviceSealRefused) {
		enumerate = servicePageSealer(self.sealer)
		me, err = enumerate.host.self()
	}
	if err != nil {
		return err
	}
	if me.MemberId == nil {
		return nil
	}
	// The choice of an enclave for plans says nothing of the member's other secrets, so the device's own standing is
	// read first.
	consented, err := self.sealer.host.consented(me.SidecarId, *me.MemberId)
	if err == nil && !consented {
		consented, err = enumerate.host.consented(me.SidecarId, *me.MemberId)
	}
	if err == nil && !consented {
		// an enclave without the plans' logins may have the provider keys
		consented, err = providerKeySealer(self.sealer).host.consented(me.SidecarId, *me.MemberId)
	}
	if err != nil || !consented {
		return err
	}
	repoIds, err := self.store.secretRepos(*me.MemberId)
	if err != nil {
		return err
	}
	// a sync that reads every repo's record replaces the hold; one that leaves a repo unread only adds to it
	complete := len(repoIds) <= max(0, self.settings.RepoScanMaxCount)
	repoIds = repoIds[:min(len(repoIds), max(0, self.settings.RepoScanMaxCount))]
	errs := []error{}
	held := [][]byte{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return err
		}
		result, err := self.syncRepoWithLock(ctx, repoId)
		if result != nil && result.heldKnown {
			held = append(held, result.Held...)
		} else {
			complete = false
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
		}
	}
	if err := self.recordHolds(held, complete); err != nil {
		errs = append(errs, fmt.Errorf("the hold: %w", err))
	}
	return errors.Join(errs...)
}

// One repo's sync, now: see the file header. It adds the keys the repo's entries hold to the hold, and takes none away.
func (self *DeviceSealKeeper) SyncRepo(ctx context.Context, repoId Id) (*DeviceSealRepoSync, error) {
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	result, err := self.syncRepoWithLock(ctx, repoId)
	if result != nil && result.heldKnown {
		if holdErr := self.recordHolds(result.Held, false); holdErr != nil {
			err = errors.Join(err, fmt.Errorf("the hold: %w", holdErr))
		}
	}
	return result, err
}

// One repo's sync with syncLock held: an attempt, and again after each write that lost, up to WriteRetryCount times.
func (self *DeviceSealKeeper) syncRepoWithLock(ctx context.Context, repoId Id) (*DeviceSealRepoSync, error) {
	conflicts := 0
	for {
		result, err := self.syncRepoOnce(ctx, repoId)
		if result != nil {
			result.Conflicts = conflicts
		}
		if !errors.Is(err, errDeviceSealConflict) {
			return result, err
		}
		conflicts += 1
		if max(0, self.settings.WriteRetryCount) < conflicts {
			return result, err
		}
	}
}

// The record of a registered kind repoId holds, with its kind; nil where none stands.
func (self *DeviceSealKeeper) readRecord(ctx context.Context, repoId Id) (*DeviceSealRecordKind, *deviceSealFile, error) {
	for _, kind := range self.kinds {
		file, err := self.store.readFile(ctx, repoId, kind.FileName, self.settings.RecordMaxByteCount)
		if err != nil {
			return nil, nil, err
		}
		if file != nil {
			return kind, file, nil
		}
	}
	return nil, nil, nil
}

// One ask as read, with its path version and the sidecar whose push wrote it.
type deviceSealAskRead struct {
	ask     *DeviceSealAsk
	path    string
	version uint64
	signer  Id
}

// Whether the ask is its device's own word: the push that wrote it is the device's.
func (self *deviceSealAskRead) own() bool {
	return self.signer == self.ask.SidecarId
}

// The asks repoId holds that read, at most AskMaxCount files in name order. One that does not hold to the format, or
// is of a later format, is left alone and unanswered: it is no ask this build can judge.
func (self *DeviceSealKeeper) readAsks(ctx context.Context, repoId Id) ([]*deviceSealAskRead, error) {
	names, err := self.store.listFiles(ctx, repoId, deviceSealAskDirectory)
	if err != nil {
		return nil, err
	}
	names = names[:min(len(names), max(0, self.settings.AskMaxCount))]
	asks := []*deviceSealAskRead{}
	for _, name := range names {
		path := deviceSealAskDirectory + "/" + name
		file, err := self.store.readFile(ctx, repoId, path, self.settings.AskMaxByteCount)
		if errors.Is(err, errDeviceSealFormat) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if file == nil {
			continue
		}
		ask, err := parseDeviceSealAsk(file.Content, name)
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[seal]an ask in %s is left alone: %v", repoId, err)
			}
			continue
		}
		asks = append(asks, &deviceSealAskRead{ask: ask, path: path, version: file.Version, signer: file.SignerSidecarId})
	}
	return asks, nil
}

// One attempt at a repo: read the record and the asks, decide, and write it all in one push held to what it read. A
// drop alone writes nothing: it rides on the repo's next write (§25.6), a re-seal's, an answer's or an ask's. A gkm
// that does not answer leaves the asks for the next sync and keeps the rest of the step, its error returned after.
func (self *DeviceSealKeeper) syncRepoOnce(ctx context.Context, repoId Id) (*DeviceSealRepoSync, error) {
	result := &DeviceSealRepoSync{}
	sealer := self.sealer
	me, ownerId, err := sealer.member(repoId)
	if sidecarEnrolledPageLeg && errors.Is(err, ErrDeviceSealRefused) {
		sealer = servicePageSealer(self.sealer)
		me, ownerId, err = sealer.member(repoId)
	}
	planOnly := errors.Is(err, ErrDeviceSealRefused)
	if planOnly {
		sealer = planSealer(ctx, self.sealer)
		me, ownerId, err = sealer.member(repoId)
		if errors.Is(err, ErrDeviceSealRefused) {
			sealer = providerKeySealer(self.sealer)
			me, ownerId, err = sealer.member(repoId)
		}
	}
	if err != nil {
		return result, err
	}
	kind, file, err := self.readRecord(ctx, repoId)
	if err != nil && !connectionRepoHoldsNone(err) {
		return result, err
	}
	if kind == nil {
		// no record this keeper keeps, or a repo that can hold none, as one that nobody makes any more: no entry of this
		// device's stands here
		result.Held = [][]byte{}
		result.heldKnown = true
		return result, nil
	}
	result.FileName = kind.FileName
	record, err := kind.Parse(file.Content)
	if err != nil {
		return result, fmt.Errorf("%w: %s does not parse", errDeviceSealFormat, kind.FileName)
	}
	connection, isConnection := record.(*Connection)
	plan := isConnection && connection != nil && connection.Kind == ConnectionKindPlan && connection.Plan != nil
	// on ur.io's page a kind with its own scope has its own host, whichever other host the member was read by
	_, providerKey := record.(*ProviderKeyRecord)
	if planOnly && !plan && !providerKey && !(sidecarEnrolledPageLeg && kind.Scope != nil) {
		result.heldKnown = true
		return result, nil
	}
	if me.Platform == DeviceSealPlatformPage && !pageCanAsk(record) {
		return result, nil
	}
	// Eligibility to enumerate a repo never authorizes an answer. Read
	// the current admission again under the parsed record's own scope.
	scoped := kind.Scope != nil
	if scoped || plan || me.Platform == DeviceSealPlatformPage {
		switch {
		case scoped:
			sealer = kind.Scope(self.sealer)
		case plan:
			sealer = planSealer(ctx, self.sealer)
		default:
			sealer = servicePageSealer(self.sealer)
		}
		fresh, owner, err := sealer.member(repoId)
		if (scoped || planOnly) && errors.Is(err, ErrDeviceSealRefused) {
			// a device the kind leaves out holds none of its values and asks for none
			result.Held = [][]byte{}
			result.heldKnown = true
			return result, nil
		}
		if plan && me.Platform != DeviceSealPlatformPage && errors.Is(err, ErrDeviceSealRefused) {
			// the person has not let this enclave hold their logins, so it asks for none
			result.heldKnown = true
			return result, nil
		}
		if err != nil {
			return result, err
		}
		if owner != ownerId || fresh.SidecarId != me.SidecarId || fresh.Platform != me.Platform {
			return result, ErrDeviceSealRefused
		}
		me = fresh
	}
	secrets := slices.DeleteFunc(slices.Clone(record.SealedSecrets()), func(secret *DeviceSealedSecret) bool { return secret == nil })
	for _, secret := range secrets {
		if err := secret.check(self.settings); err != nil {
			return result, err
		}
	}
	// the keys this device's entries are sealed to, which check held to 64 hex: as read, until a write changes them
	ownHeld := func() [][]byte {
		held := [][]byte{}
		for _, secret := range secrets {
			if entry := secret.Entry(me.SidecarId); entry != nil {
				if keySha256, err := hex.DecodeString(entry.ReaderKeySha256); err == nil {
					held = append(held, keySha256)
				}
			}
		}
		return held
	}
	result.Held = ownHeld()
	result.heldKnown = true
	asks, err := self.readAsks(ctx, repoId)
	if err != nil {
		return result, err
	}

	now := sealer.clock.Now()
	keys, ownKey, err := sealer.ownKeys(now)
	if err != nil {
		return result, err
	}
	ownKeyHex := ""
	if ownKey != nil {
		ownKeyHex = hex.EncodeToString(ownKey.KeySha256)
	}
	consentedIds := map[Id]bool{}
	consented := func(device Id) (bool, error) {
		if held, found := consentedIds[device]; found {
			return held, nil
		}
		held, err := sealer.host.consented(device, ownerId)
		if err != nil {
			return false, err
		}
		consentedIds[device] = held
		return held, nil
	}
	// whether the record changed in a way that is written for itself: a re-seal or an answer, not a drop alone
	changed := false
	dropped := 0

	// drop what opens for none of the member's devices, and this device's own entries on a key it erased; an entry of a
	// consented device stays whatever its age, its device holding the key's private half while it is sealed to it
	for _, secret := range secrets {
		for _, holder := range secret.Holders() {
			drop := false
			if holder == me.SidecarId {
				drop = !deviceSealKeeps(keys, secret.Entry(holder).ReaderKeySha256)
			} else {
				held, err := consented(holder)
				if err != nil {
					return result, err
				}
				drop = !held
			}
			if drop && secret.dropEntry(holder) {
				dropped += 1
				if former, ok := record.(deviceSealFormerRecord); ok && holder != me.SidecarId {
					tells, err := providerKeyTellsFormer(sealer.host, holder)
					if err != nil {
						return result, err
					}
					if tells {
						former.formerHolder(holder)
					}
				}
			}
		}
	}

	if former, ok := record.(deviceSealFormerRecord); ok && file.SignerSidecarId != (Id{}) && 0 < len(secrets) {
		held, err := consented(file.SignerSidecarId)
		if err != nil {
			return result, err
		}
		tells := !held
		if tells {
			if tells, err = providerKeyTellsFormer(sealer.host, file.SignerSidecarId); err != nil {
				return result, err
			}
		}
		if tells {
			former.formerHolder(file.SignerSidecarId)
		}
	}

	// the asks this keeper may answer: each its device's own word, of a consented device, with a value that holds no
	// entry for it sealed to the key it named; this device's own file, whoever wrote it, apart
	var ownAsk *deviceSealAskRead
	askerIds := []Id{}
	for _, read := range asks {
		if read.ask.SidecarId == me.SidecarId {
			ownAsk = read
			continue
		}
		if read.ask.Platform == DeviceSealPlatformPage && !pageCanAsk(record) {
			continue
		}
		if !read.own() {
			// another device's push in this one's name: removed below, never answered
			continue
		}
		held, err := consented(read.ask.SidecarId)
		if err != nil {
			return result, err
		}
		if !held {
			continue
		}
		if slices.ContainsFunc(secrets, func(secret *DeviceSealedSecret) bool {
			entry := secret.Entry(read.ask.SidecarId)
			return entry == nil || entry.ReaderKeySha256 != read.ask.ReaderKeySha256
		}) {
			askerIds = append(askerIds, read.ask.SidecarId)
		}
	}
	recipients := map[Id]*GkmReaderKey{}
	var recipientsErr error
	if 0 < len(askerIds) {
		recipients, recipientsErr = sealer.recipientKeys(ctx, repoId, ownerId, askerIds, now)
		if recipientsErr != nil {
			recipients = map[Id]*GkmReaderKey{}
		}
	}

	// re-seal this device's own entries to its newest key, and seal one for each asker
	for _, secret := range secrets {
		own := secret.Entry(me.SidecarId)
		if own == nil {
			continue
		}
		stale := ownKey != nil && own.ReaderKeySha256 != ownKeyHex
		toSeal := []Id{}
		for _, askerId := range askerIds {
			readerKey := recipients[askerId]
			entry := secret.Entry(askerId)
			if readerKey != nil && (entry == nil || entry.ReaderKeySha256 != hex.EncodeToString(readerKey.KeySha256)) {
				toSeal = append(toSeal, askerId)
			}
		}
		if !stale && len(toSeal) == 0 {
			continue
		}
		err := func() error {
			value, err := sealer.openEntry(repoId, secret.Purpose, own)
			if errors.Is(err, ErrDeviceSealNoEntry) {
				// an entry that does not open is no entry: it goes, and this device asks
				if secret.dropEntry(me.SidecarId) {
					dropped += 1
				}
				return nil
			}
			if err != nil {
				return err
			}
			defer clear(value)
			if stale {
				resealed, err := sealer.sealOwn(repoId, secret.Purpose, me, ownKey, value)
				if err != nil {
					return err
				}
				secret.putEntry(resealed)
				result.Resealed += 1
				changed = true
			}
			for _, askerId := range toSeal {
				readerKey := recipients[askerId]
				entry, err := sealer.sealEntry(repoId, secret.Purpose, askerId, readerKey.PublicKey, readerKey.KeySha256, readerKey.Body.GetNotAfter(), value)
				if err != nil {
					return err
				}
				secret.putEntry(entry)
				if !slices.Contains(result.Sealed, askerId) {
					result.Sealed = append(result.Sealed, askerId)
				}
				changed = true
			}
			return nil
		}()
		if err != nil {
			return result, err
		}
		if self.settings.EntryMaxCount < len(secret.Entries) {
			return result, fmt.Errorf("%w: %d entries, more than %d", errDeviceSealFormat, len(secret.Entries), self.settings.EntryMaxCount)
		}
	}

	// whether this device still lacks an entry that opens of a value of the record
	needsEntry := slices.ContainsFunc(secrets, func(secret *DeviceSealedSecret) bool {
		entry := secret.Entry(me.SidecarId)
		return entry == nil || !deviceSealKeeps(keys, entry.ReaderKeySha256)
	})

	// the asks of other devices to remove: written by another device than the one each names, answered, of a device
	// no longer consented, or of a record that holds no value
	writes := []*deviceSealWrite{}
	for _, read := range asks {
		ask := read.ask
		if ask.SidecarId == me.SidecarId {
			continue
		}
		remove := !read.own()
		if !remove {
			held, err := consented(ask.SidecarId)
			if err != nil {
				return result, err
			}
			answered := true
			for _, secret := range secrets {
				entry := secret.Entry(ask.SidecarId)
				readerKey := recipients[ask.SidecarId]
				answered = answered && entry != nil && (entry.ReaderKeySha256 == ask.ReaderKeySha256 ||
					readerKey != nil && entry.ReaderKeySha256 == hex.EncodeToString(readerKey.KeySha256))
			}
			remove = !held || len(secrets) == 0 || answered
		}
		if remove {
			writes = append(writes, &deviceSealWrite{Path: read.path, Remove: true, IfVersion: read.version})
			result.AsksRemoved += 1
		}
	}

	// this device's own ask: written where it lacks an entry and no ask of its own push names its newest key and
	// platform, over whatever stands at its path; removed where it needs no entry, or another device wrote it
	switch {
	case needsEntry && ownKey != nil:
		if ownAsk == nil || !ownAsk.own() || ownAsk.ask.ReaderKeySha256 != ownKeyHex || ownAsk.ask.Platform != me.Platform {
			ask, err := json.Marshal(&DeviceSealAsk{
				Format:          deviceSealAskFormat,
				SidecarId:       me.SidecarId,
				Platform:        me.Platform,
				ReaderKeySha256: ownKeyHex,
				AskedAtMs:       now.UnixMilli(),
			})
			if err != nil {
				return result, err
			}
			ifVersion := uint64(0)
			if ownAsk != nil {
				ifVersion = ownAsk.version
			}
			writes = append(writes, &deviceSealWrite{Path: DeviceSealAskPath(me.SidecarId), Content: ask, IfVersion: ifVersion, Versionless: true})
			result.Asked = true
		}
	case ownAsk != nil && (!needsEntry || !ownAsk.own()):
		writes = append(writes, &deviceSealWrite{Path: ownAsk.path, Remove: true, IfVersion: ownAsk.version})
		result.AsksRemoved += 1
	}
	// the record goes where it changed for itself, or rides on the asks' push with what was dropped
	// A revoked plan copy is removed even when no device is asking, and a scoped record's with it.
	if changed || (0 < dropped && (plan || scoped || 0 < len(writes))) {
		marshaled, err := record.Marshal()
		if err != nil {
			return result, err
		}
		if self.settings.RecordMaxByteCount < len(marshaled) {
			return result, fmt.Errorf("%w: %s would pass %d bytes", errDeviceSealFormat, kind.FileName, self.settings.RecordMaxByteCount)
		}
		writes = append([]*deviceSealWrite{{Path: kind.FileName, Content: marshaled, IfVersion: file.Version}}, writes...)
		result.Dropped = dropped
	}
	if len(writes) == 0 || me.ReadOnly {
		// nothing to write, or a read_only device, which writes nothing: what it decided waits for one that writes,
		// and its entries stand as read
		if me.ReadOnly {
			return &DeviceSealRepoSync{FileName: kind.FileName, Held: result.Held, heldKnown: true}, recipientsErr
		}
		return result, recipientsErr
	}
	if plan || scoped {
		for _, device := range result.Sealed {
			if held, err := sealer.host.consented(device, ownerId); err != nil || !held {
				return result, ErrDeviceSealRefused
			}
		}
	}
	testHookBarrier("oauth_seal.write.before", repoId.String())
	err = self.store.write(ctx, repoId, writes, &file.head)
	testHookBarrier("oauth_seal.write.after", repoId.String())
	if err != nil {
		return result, err
	}
	result.Wrote = true
	result.Held = ownHeld()
	return result, recipientsErr
}

// Records the keys the hold keeps (see the file header): found replaces the record where complete, else joins what
// it holds, either way only keys this device still keeps. Nothing is written where the record would not change.
func (self *DeviceSealKeeper) recordHolds(found [][]byte, complete bool) error {
	standing, err := self.sealer.host.heldReaderKeys()
	if err != nil && !complete {
		return err
	}
	holds := slices.Clone(found)
	if !complete {
		holds = append(holds, standing...)
	}
	keys, err := self.sealer.host.ownReaderKeys()
	if err != nil {
		return err
	}
	holds = slices.DeleteFunc(holds, func(held []byte) bool {
		return !slices.ContainsFunc(keys, func(key *deviceSealOwnKey) bool { return key != nil && bytes.Equal(key.KeySha256, held) })
	})
	slices.SortFunc(holds, bytes.Compare)
	holds = slices.CompactFunc(holds, bytes.Equal)
	if standing != nil && slices.EqualFunc(holds, standing, bytes.Equal) {
		return nil
	}
	return self.sealer.host.holdReaderKeys(holds)
}

// Registers the keeper, which every Sidecar on a compute leg then constructs, and its hold on this device's
// ReaderKeys, which its gkm upkeep then asks before it erases one.
func init() {
	registerComputeComponent(deviceSealComponentName, newSidecarDeviceSealKeeper, (*DeviceSealKeeper).Close)
	registerGkmReaderKeyHold(deviceSealHeld)
}

// GkmUpkeepArgs.Held for sidecar's upkeep: whether its keeper's hold record names the key. A record that does not
// read is an error, which upkeep answers by keeping the key.
func deviceSealHeld(sidecar *Sidecar, keySha256 []byte) (bool, error) {
	holds, err := (&deviceSealSidecarHost{sidecar: sidecar}).heldReaderKeys()
	if err != nil {
		return false, err
	}
	return deviceSealHolds(holds, keySha256), nil
}

// The keeper over sidecar's DeviceSealer and evs, with every registered kind, its loop on the Sidecar's lifetime.
// Reads nothing of the network while it constructs.
func newSidecarDeviceSealKeeper(sidecar *Sidecar) (*DeviceSealKeeper, error) {
	sealer, err := newSidecarDeviceSealer(sidecar)
	if err != nil {
		return nil, err
	}
	ctx := sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer:   sealer,
		Store:    &deviceSealSidecarStore{sidecar: sidecar},
		Kinds:    deviceSealRecordKinds,
		Settings: sealer.settings,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
		Ctx:      ctx,
	})
}

// This Sidecar's seal keeper (§25.6), whose Sealer the stores of connections and calendar links seal and open their
// values with, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) DeviceSealKeeper() (*DeviceSealKeeper, error) {
	return sidecarComputeComponent[DeviceSealKeeper](self, deviceSealComponentName)
}

// The keeper's store over a Sidecar: its verified state and its evs client, each looked up at use.
type deviceSealSidecarStore struct {
	sidecar *Sidecar
}

// This Sidecar's evs client, or why there is none.
func (self *deviceSealSidecarStore) evs() (*EvsClient, error) {
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, errors.New("device seal: no evs client runs")
	}
	return client, nil
}

// See deviceSealStore.
func (self *deviceSealSidecarStore) secretRepos(memberId Id) ([]Id, error) {
	host := deviceSealSidecarHost{sidecar: self.sidecar}
	state, err := host.state()
	if err != nil {
		return nil, err
	}
	testHookBarrier("oauth_seal.repos.snapshot", memberId.String())
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	repoIds := []Id{}
	for _, repoId := range acl.RepoIds() {
		repo := acl.Repo(repoId)
		if repo.GetKind() != protocol.RepoKind_REPO_KIND_SECRET || deviceSealRepoDeleted(repo) {
			continue
		}
		if ownerId, err := IdFromBytes(repo.GetOwnerMemberId()); err == nil && ownerId == memberId {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds, nil
}

// Whether the row's repo is deleted and not restored.
func deviceSealRepoDeleted(repo *protocol.AclRepo) bool {
	deletion := repo.GetDeletion()
	return deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0
}

// Whether err, a read's, is evs refusing repoId because it was deleted, by the network's log followed once more. evs
// refuses a deleted repo at once, before this device hears that another of the member's deleted it (§11.12), and one
// repo gone must not cost the device its list of the others. A refusal the log does not explain stays an error.
func (self *deviceSealSidecarStore) refusedAsDeleted(ctx context.Context, repoId Id, err error) bool {
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) {
		return false
	}
	if err := self.sidecar.evsConfigFollow(ctx); err != nil {
		return false
	}
	host := deviceSealSidecarHost{sidecar: self.sidecar}
	state, err := host.state()
	if err != nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && deviceSealRepoDeleted(acl.Repo(repoId))
}

// See deviceSealStore: the newest version, verified, with the signer its push's statement names; nil in a repo deleted
// since this device last followed the network's log.
func (self *deviceSealSidecarStore) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	client, err := self.evs()
	if err != nil {
		return nil, err
	}
	file, err := readDeviceSealFile(ctx, client, repoId, path, maxByteCount)
	if err != nil && self.refusedAsDeleted(ctx, repoId, err) {
		return nil, nil
	}
	if finished, finishErr := self.finishRepo(ctx, client, repoId, err); finishErr != nil {
		return nil, finishErr
	} else if finished {
		return readDeviceSealFile(ctx, client, repoId, path, maxByteCount)
	}
	return file, err
}

// Reads the bounded seal at the repository head and returns nil when the path is absent.
func readDeviceSealFile(ctx context.Context, client *EvsClient, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	out := &deviceSealBoundedBuffer{maxByteCount: maxByteCount}
	info, err := evsLooked[evsHeadReader](ctx, client.Repo(repoId)).ReadHead(ctx, &EvsReadArgs{Path: path}, out)
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		return nil, nil
	case out.over:
		return nil, fmt.Errorf("%w: %s is longer than %d bytes", errDeviceSealFormat, path, maxByteCount)
	case err != nil:
		return nil, err
	}
	return &deviceSealFile{
		Content: out.buffer.Bytes(), Version: info.Version, SignerSidecarId: info.SignerSidecarId,
		head: evsSecretWriteHead{version: info.HeadVersion, chain: info.headChain},
	}, nil
}

// Deletes a connection's or a calendar link's repo now, so no restore brings the sealed copies back, on whichever of
// the member's devices the person disconnects or removes it, not only the one that made it (DESIGN-COMPUTE §25.7's
// Disconnect row, QD-1659).
func (self *deviceSealSidecarStore) deleteRepo(ctx context.Context, repoId Id) error {
	client, err := self.evs()
	if err != nil {
		return err
	}
	return self.sidecar.deleteSecretRepo(ctx, client, repoId)
}

// See deviceSealStore.
func (self *deviceSealSidecarStore) listFiles(ctx context.Context, repoId Id, directory string) ([]string, error) {
	client, err := self.evs()
	if err != nil {
		return nil, err
	}
	listing, err := client.Repo(repoId).List(ctx, &EvsReadArgs{Path: directory})
	if errors.Is(err, ErrEvsPathAbsent) || (err != nil && self.refusedAsDeleted(ctx, repoId, err)) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range listing.Entries {
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			names = append(names, string(entry.Name))
		}
	}
	slices.Sort(names)
	return names, nil
}

// See deviceSealStore.
func (self *deviceSealSidecarStore) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	client, err := self.evs()
	if err != nil {
		return err
	}
	return writeDeviceSealPaths(ctx, client, repoId, writes, head)
}

// Sends the keeper's exact-head update or the calendar store's path-version update. An ask is versionless where
// admitted, and a keeper rewrite keeps the standing record's versioning setting.
func writeDeviceSealPaths(ctx context.Context, client *EvsClient, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	admitted, err := deviceSealVersionlessAdmitted(ctx, client, writes)
	if err != nil {
		return err
	}
	pathWrites := []*EvsPathWrite{}
	for _, write := range writes {
		version := write.IfVersion
		pathWrite := &EvsPathWrite{Path: write.Path, Remove: write.Remove, IfVersion: &version}
		if !write.Remove {
			versioning := EvsVersioningKeepSetting
			if write.Versionless && admitted {
				versioning = EvsVersioningOff
			}
			pathWrite.Content = bytes.NewReader(write.Content)
			pathWrite.Options = &EvsWriteOptions{Versioning: versioning}
		}
		pathWrites = append(pathWrites, pathWrite)
	}
	repo := client.Repo(repoId)
	if head == nil {
		_, err = repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: pathWrites, insists: true})
	} else {
		_, err = repo.writeSealPathsAtHead(ctx, pathWrites, *head)
	}
	var conflict *EvsPathConflictError
	if errors.Is(err, errEvsSecretHeadMoved) || errors.As(err, &conflict) || errors.Is(err, ErrEvsVersionlessConflict) || errors.Is(err, ErrEvsPathMoved) {
		return fmt.Errorf("%w: %w", errDeviceSealConflict, err)
	}
	return err
}

// Whether writes' versionless files go versionless. An answer still on its way is waited for: a new secret's repo is a
// change to the network, after which the device asks core for the gate again, and a file written versioned at that moment
// keeps each later version of the secret for good. False where no write asks for it.
func deviceSealVersionlessAdmitted(ctx context.Context, client *EvsClient, writes []*deviceSealWrite) (bool, error) {
	if !slices.ContainsFunc(writes, func(write *deviceSealWrite) bool { return write.Versionless && !write.Remove }) {
		return false, nil
	}
	admitted, err := client.awaitFormat2Admitted(ctx, client.settings.SealGateWaitTimeout)
	if errors.Is(err, ErrEvsFormat2GateUnknown) {
		return false, nil
	}
	return admitted, err
}

// A writer that keeps at most maxByteCount bytes and notes a longer stream.
type deviceSealBoundedBuffer struct {
	buffer       bytes.Buffer
	maxByteCount int
	over         bool
}

// Keeps data while the whole stays within the bound; past it keeps nothing more and errs.
func (self *deviceSealBoundedBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount < self.buffer.Len()+len(data) {
		self.over = true
		return 0, fmt.Errorf("%w: longer than %d bytes", errDeviceSealFormat, self.maxByteCount)
	}
	return self.buffer.Write(data)
}
