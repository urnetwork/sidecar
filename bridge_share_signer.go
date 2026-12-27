//go:build !ios_extension

// A share's ShareSigners in the accepting network (BRIDGE-M6-04; §17.9's share signers, D-BRIDGE-17; DESIGN-DETAILS
// 12.2.8; I-1, I-4, FS-38): the config file a ShareKey's holder writes, the rule a sidecar signs by, and the
// re-signing a new signer asks.
//
//	file    bridge/share/<share_id hex>, a BridgeShareSigner{share_id, g, a seed, its Signed ShareCert}: a config file,
//	        not a statement, so only config writers' heads change it and their signatures cover it. The seed is a
//	        double signing key's (§6.9; owner decision 821), whose 1,984-byte public key the cert certifies
//	renew   on the device that holds the ShareKey, with nobody at it (decision 1438): each ShareRenewInterval and at
//	        each entry of the log. g := the config's generation as this device holds it; due := the file's generation
//	        below g, or its cert with less than ShareRenewBelow left. A share with no file is never due: a person's yes
//	        writes the first. Due -> the newest log is read, the share must still stand as it was accepted, turned on
//	        and not ended by either side (BridgeFiler.shareRenewable), and RenewShareSigner replaces the file with
//	        Certify(share_id, g), whose cert ends with the share, in a base that changes nothing else and that every
//	        reader holds to that (config_share_renewal.go). evs refuses a head sealed at g once g no longer covers the
//	        config's holders_shrunk_at (§10.6's write gate): the signer that did not land is dropped, the device reads
//	        the generation again, and starts over with a new seed, as it does at once where another writer's head
//	        landed first. A pass that left a due signer unwritten is followed by another after ShareRenewRetryInterval,
//	        since a removed device holds the old signer until then. Not due is nothing: a second pass at g is a no-op
//	use     a sidecar signs with a share's file only when its share_id is the path's, its cert parses as a ShareCert
//	        of that share whose generation is the file's and whose signer key is the seed's public key, its cert is
//	        unexpired, and its generation is at least the newest this sidecar has used for the share (the floor), so
//	        it never signs below a generation it already used, and goes on with an unexpired signer of an older
//	        generation until the holder's renewal lands
//	resign  a new signer -> the host re-signs each live window client of that share's links, whose next contracts
//	        carry it (BridgeComponent.ResignShares)
//	bound   a holder device revoked, or a holder member no longer an admin, can still certify until the sharing
//	        network revokes the share, though with the team_roles feature on a base takes the file only from one who may
//	        change the access policy (config_base_changes.go): every compile of the accepting network names it in
//	        bridge_alarm share_holder_removed (BridgeShareHolderRemoved, bridge_compile.go), once a share and id
//
// The write gate is the fence against a stale holder: a holder that read generation 7, certified it and writes after
// the network rotated to 8 for a removal cannot land the file in a head sealed at 7, so the removed sidecar, which
// holds 7's key, reads no seed whose cert outlives its removal by more than a cert's lifetime. The holder's own view
// cannot be that fence, since its view is what is stale.
//
// A seed never leaves the sidecar role: a BridgeShareSignerFile is not in BridgeState, crosses no device RPC and prints
// as its ids alone. testHookSecret runs where a seed is read from a file. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A bridge/share file a sidecar does not sign with: not its path's share, a cert that is no ShareCert of the share
	// at the file's generation, a seed the cert does not certify, an expired cert, or a generation below one this
	// sidecar already used.
	ErrBridgeShareSignerRefused = errors.New("bridge share signer refused")
	// The renewal did not land: no config writer runs here, this device holds no ShareKey of the share, or the write
	// was refused. A signer that did not land is dropped, never written again.
	ErrBridgeShareSignerRenew = errors.New("bridge share signer renewal did not land")
)

// A share's signer as a sidecar role may sign with it (the file's use row). Its seed stays inside: nothing prints
// or exports it.
type BridgeShareSignerFile struct {
	ShareId Id
	// g, the config generation the cert names.
	Generation uint64
	// When the cert stops admitting: a delegation it signs is admitted until the earlier of this and its own.
	NotAfterMs int64
	// The Signed ShareCert as the file carries it, which every delegation the signer signs carries too.
	CertSigned []byte
	// The devices whose word on the share this network takes: what the sharing network's invite named.
	Vouchers []*bridge.BridgeShareVoucher

	seed []byte
}

// The use's ids alone: never the seed (I-7).
func (self BridgeShareSignerFile) String() string {
	return fmt.Sprintf("BridgeShareSignerFile(share %s, generation %d)", self.ShareId, self.Generation)
}

// As String, so %#v prints no seed either.
func (self BridgeShareSignerFile) GoString() string {
	return self.String()
}

// The ids alone, as String: the seed is in no encoding of a use.
func (self BridgeShareSignerFile) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"share_id": self.ShareId.String(), "generation": self.Generation, "not_after_ms": self.NotAfterMs})
}

// Signs body as the share's signer (bridge.ShareSignerSign), for WindowDelegationSigned.
func (self *BridgeShareSignerFile) sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	if purpose != bridge.SignedPurposeWindowDelegation || signedType != bridge.SignedType_SIGNED_WINDOW_DELEGATION {
		return nil, fmt.Errorf("%w: a share signer signs only share-link window delegations", ErrBridgeShareSignerRefused)
	}
	return bridge.ShareSignerSign(self.ShareId.Bytes(), self.seed, body)
}

// Reads a share's signer file from a head as the use row holds it, but the floor and the cert's expiry, which
// BridgeShareSignerUsable judges at a time. Nil and no error for a head with no file for the share.
func ReadBridgeShareSigner(head *ConfigHead, shareId Id) (*BridgeShareSignerFile, error) {
	if head == nil || shareId == (Id{}) {
		return nil, nil
	}
	fileBytes, err := head.fileBytes(ConfigHeadBridgeSharePath(shareId))
	if err != nil || fileBytes == nil {
		return nil, err
	}
	file := &bridge.BridgeShareSigner{}
	if err := proto.Unmarshal(fileBytes, file); err != nil || bridgeLedgerUnknownFields(file) {
		return nil, fmt.Errorf("%w: the file is no BridgeShareSigner", ErrBridgeShareSignerRefused)
	}
	if !bytes.Equal(file.GetShareId(), shareId.Bytes()) {
		return nil, fmt.Errorf("%w: a file of another share than its path's", ErrBridgeShareSignerRefused)
	}
	if len(file.GetSignerSeed()) != bridge.SigningKeySeedSize {
		return nil, fmt.Errorf("%w: a seed of %d bytes", ErrBridgeShareSignerRefused, len(file.GetSignerSeed()))
	}
	// The host verifies the signature under the pinned ShareKey. Here, check the envelope's form and its
	// consistency with the file.
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(file.GetShareCert(), signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_SHARE_CERT) ||
		signed.GetWebauthn() != nil {
		return nil, fmt.Errorf("%w: a cert that is no Signed ShareCert", ErrBridgeShareSignerRefused)
	}
	if len(signed.GetSignature()) != bridge.SigningSignatureSize || len(signed.GetKeyId()) != bridge.SigningKeyHashSize {
		return nil, fmt.Errorf("%w: a cert with an invalid signature or key ID length", ErrBridgeShareSignerRefused)
	}
	if len(signed.GetPublicKey()) != bridge.SigningPublicKeySize {
		return nil, fmt.Errorf("%w: a cert with an invalid public key length", ErrBridgeShareSignerRefused)
	}
	if keyHash := bridge.SigningKeyHash(signed.GetPublicKey()); !bytes.Equal(signed.GetKeyId(), keyHash[:]) {
		return nil, fmt.Errorf("%w: a cert whose key ID and public key differ", ErrBridgeShareSignerRefused)
	}
	cert := &bridge.ShareCert{}
	if err := proto.Unmarshal(signed.GetBody(), cert); err != nil || 0 < len(cert.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: a cert that does not decode", ErrBridgeShareSignerRefused)
	}
	seed := bytes.Clone(file.GetSignerSeed())
	testHookSecret("bridge-share-signer", seed)
	signerPublicKey, err := bridgeShareSigningPublicKey(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeShareSignerRefused, err)
	}
	switch {
	case !bytes.Equal(cert.GetShareId(), shareId.Bytes()) || !bytes.Equal(signed.GetSignerId(), shareId.Bytes()):
		return nil, fmt.Errorf("%w: a cert of another share", ErrBridgeShareSignerRefused)
	case cert.GetConfigGeneration() != file.GetConfigGeneration() || cert.GetConfigGeneration() == 0:
		return nil, fmt.Errorf("%w: a cert of another generation than the file's", ErrBridgeShareSignerRefused)
	case !bytes.Equal(cert.GetSignerPublicKey(), signerPublicKey):
		return nil, fmt.Errorf("%w: a seed the cert does not certify", ErrBridgeShareSignerRefused)
	}
	return &BridgeShareSignerFile{
		ShareId: shareId, Generation: cert.GetConfigGeneration(), NotAfterMs: cert.GetNotAfterMs(),
		CertSigned: bytes.Clone(file.GetShareCert()), Vouchers: file.GetVouchers(), seed: seed,
	}, nil
}

// Whether a sidecar signs with use at nowMs given the newest generation it already used for the share (the file's
// use row): its cert unexpired and its generation no lower than the floor.
func BridgeShareSignerUsable(use *BridgeShareSignerFile, floor uint64, nowMs int64) error {
	switch {
	case use == nil:
		return fmt.Errorf("%w: no signer", ErrBridgeShareSignerRefused)
	case use.NotAfterMs <= nowMs:
		return fmt.Errorf("%w: its cert expired: the share lapsed until its holder renews", ErrBridgeShareSignerRefused)
	case use.Generation < floor:
		return fmt.Errorf("%w: a generation below one this sidecar already used", ErrBridgeShareSignerRefused)
	}
	return nil
}

// The newest generation a sidecar has signed with, a share: the floor of the use row, kept across restarts in the
// store it is given so a restart never signs below it. Safe for concurrent use.
type BridgeShareSignerFloors struct {
	stateLock sync.Mutex
	floors    map[Id]uint64
	// nil keeps the floors in memory alone
	save func(floors map[Id]uint64) error
}

// Floors starting from loaded, saved through save at each rise; a nil save keeps them in memory alone.
func NewBridgeShareSignerFloors(loaded map[Id]uint64, save func(floors map[Id]uint64) error) *BridgeShareSignerFloors {
	floors := map[Id]uint64{}
	for shareId, generation := range loaded {
		floors[shareId] = generation
	}
	return &BridgeShareSignerFloors{floors: floors, save: save}
}

// The newest generation used for a share, 0 for none.
func (self *BridgeShareSignerFloors) Floor(shareId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.floors[shareId]
}

// Notes that a signer of generation is about to sign for the share: the floor rises to it, saved before the caller
// signs, so a kill after the signature leaves the floor at least there. An error leaves the floor as it was.
func (self *BridgeShareSignerFloors) Use(shareId Id, generation uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if generation <= self.floors[shareId] {
		return nil
	}
	if self.save != nil {
		next := map[Id]uint64{}
		for held, floor := range self.floors {
			next[held] = floor
		}
		next[shareId] = generation
		if err := self.save(next); err != nil {
			return err
		}
	}
	self.floors[shareId] = generation
	return nil
}

// Tunables of the renewal.
type BridgeShareSignerSettings struct {
	// How often a holder looks at each share it holds the ShareKey of: 1 h (DESIGN-DETAILS 12.2.2's
	// ShareRenewInterval).
	RenewInterval time.Duration
	// A cert with less than this left is renewed at its generation: 144 h, so a device that runs now and then renews at
	// each start, and its 7 days begin anew each day it runs (ShareRenewBelow).
	RenewBelow time.Duration
	// How many times one renewal starts over at once, after the write gate refused its head and the generation moved, or
	// after another writer's head landed first: 3. Each start makes a new seed. Non-positive tries once.
	RenewAttemptCount int
	// How long after a pass that left a due signer unwritten the next one runs, doubling at each further one up to
	// RenewRetryMaxInterval: 5 s to 5 min. A removed device holds the old signer until one lands, so a renewal another
	// save or an outage refused never waits out RenewInterval.
	RenewRetryInterval    time.Duration
	RenewRetryMaxInterval time.Duration
}

// DESIGN-DETAILS 12.2.2's values.
func DefaultBridgeShareSignerSettings() *BridgeShareSignerSettings {
	return &BridgeShareSignerSettings{
		RenewInterval:         time.Hour,
		RenewBelow:            144 * time.Hour,
		RenewAttemptCount:     3,
		RenewRetryInterval:    5 * time.Second,
		RenewRetryMaxInterval: 5 * time.Minute,
	}
}

// What a renewer is built over.
type BridgeShareSignerRenewerArgs struct {
	// The ShareKeys this device holds.
	Keyring *BridgeShareKeyring
	// The accepting network's verified config, and the reader of the head its base names.
	Config BridgeFilerConfig
	Heads  ConfigHeadReader
	// What publishes a renewal, and can publish nothing else; nil, or a nil answer, where none runs: nothing is renewed.
	Writer func() BridgeShareSignerWriter
	// Reads the newest log, before a due share is looked at: a device that slept renews nothing on what it knew then.
	CatchUp func(ctx context.Context) error
	// Whether the share stands as its person took it, and when it ends, 0 for no end known (BridgeFiler.shareRenewable):
	// an error renews nothing.
	Renewable func(ctx context.Context, shareId Id) (int64, error)
	// The config repo's generation as this device holds it (GkmClient.CurrentRepoKey's).
	Generation func(ctx context.Context) (uint64, error)
	Clock      Clock
	Log        Logger
	Settings   *BridgeShareSignerSettings
}

// The one act a renewal needs of a config writer: ConfigWriter is one.
type BridgeShareSignerWriter interface {
	RenewShareSigner(ctx context.Context, shareId Id, file []byte) (*bridge.AuthPin, error)
}

var _ BridgeShareSignerWriter = (*ConfigWriter)(nil)

// The renew loop of a ShareKey's holder (the file's renew row).
type BridgeShareSignerRenewer struct {
	args     *BridgeShareSignerRenewerArgs
	settings *BridgeShareSignerSettings
	clock    Clock
	log      Logger
}

// A renewer over args, whose Keyring, Config, Generation, CatchUp and Renewable are required.
func NewBridgeShareSignerRenewer(args *BridgeShareSignerRenewerArgs) (*BridgeShareSignerRenewer, error) {
	if args == nil || args.Keyring == nil || args.Config == nil || args.Generation == nil || args.CatchUp == nil || args.Renewable == nil {
		return nil, fmt.Errorf("%w: a share signer renewer needs its keyring, config, generation, log and judge", errInvalidSettings)
	}
	settings := DefaultBridgeShareSignerSettings()
	if args.Settings != nil {
		if 0 < args.Settings.RenewInterval {
			settings.RenewInterval = args.Settings.RenewInterval
		}
		if 0 < args.Settings.RenewBelow {
			settings.RenewBelow = args.Settings.RenewBelow
		}
		settings.RenewAttemptCount = args.Settings.RenewAttemptCount
		if 0 < args.Settings.RenewRetryInterval {
			settings.RenewRetryInterval = args.Settings.RenewRetryInterval
		}
		if 0 < args.Settings.RenewRetryMaxInterval {
			settings.RenewRetryMaxInterval = args.Settings.RenewRetryMaxInterval
		}
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	return &BridgeShareSignerRenewer{args: args, settings: settings, clock: clock, log: loggerOrDefault(args.Log)}, nil
}

// Whether the share's signer file, as the newest verified head holds it, is due for generation: false for a head with no
// file, since no renewal writes a share's first.
func (self *BridgeShareSignerRenewer) due(ctx context.Context, shareId Id, generation uint64) (bool, error) {
	state := self.args.Config.State()
	if state == nil {
		return false, fmt.Errorf("%w: no verified state", ErrBridgeShareSignerRenew)
	}
	base := state.Base()
	if base == nil || self.args.Heads == nil {
		return false, nil
	}
	head, err := self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return false, fmt.Errorf("%w: the head: %w", ErrBridgeShareSignerRenew, err)
	}
	if head == nil || len(head.recordSha256(ConfigHeadBridgeSharePath(shareId))) == 0 {
		return false, nil
	}
	use, err := ReadBridgeShareSigner(head, shareId)
	if err != nil {
		// a renewal goes on from the signer that stands, and this is none: the share is ended, or accepted again
		return false, fmt.Errorf("%w: %w", ErrBridgeShareSignerRenew, err)
	}
	return use.Generation < generation || use.NotAfterMs-self.clock.Now().UnixMilli() < self.settings.RenewBelow.Milliseconds(), nil
}

// One pass for one share (the file's renew row): true when a new signer landed, false when none was due.
// ErrBridgeShareSignerRenew when one was due and did not land; the signer it made is dropped.
func (self *BridgeShareSignerRenewer) Renew(ctx context.Context, shareId Id) (bool, error) {
	var writer BridgeShareSignerWriter
	if self.args.Writer != nil {
		writer = self.args.Writer()
	}
	if writer == nil {
		return false, fmt.Errorf("%w: no config writer runs for this network on this device", ErrBridgeShareSignerRenew)
	}
	var failed error
	for range max(1, self.settings.RenewAttemptCount) {
		// first on what this device holds, so a pass with nothing due calls nobody, then on the newest log
		generation, due, err := self.look(ctx, shareId, failed)
		if err != nil || !due {
			return false, err
		}
		if err := self.args.CatchUp(ctx); err != nil {
			return false, fmt.Errorf("%w: the newest log: %w", ErrBridgeShareSignerRenew, err)
		}
		if generation, due, err = self.look(ctx, shareId, failed); err != nil || !due {
			return false, err
		}
		endsMs, err := self.args.Renewable(ctx, shareId)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrBridgeShareSignerRenew, err)
		}
		if self.endsWithShare(ctx, shareId, generation, endsMs) {
			// it runs as long as the share does already
			return false, nil
		}
		// every start certifies a new seed: one that did not land is never written again
		file, err := self.args.Keyring.CertifyUntil(ctx, shareId, generation, endsMs)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrBridgeShareSignerRenew, err)
		}
		// whose word on the share counts is the accept's to say, and stays as it is
		file.Vouchers = self.vouchers(ctx, shareId)
		fileBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(file)
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrBridgeShareSignerRenew, err)
		}
		barrierKey := shareId.String()
		// between the holder's read of the generation and its write: where a removal's rotation races it
		testHookBarrier("bridge_share_signer.renew.write.before", barrierKey)
		_, err = writer.RenewShareSigner(ctx, shareId, fileBytes)
		testHookBarrier("bridge_share_signer.renew.write.after", barrierKey)
		if err == nil {
			return true, nil
		}
		failed = errors.Join(failed, err)
		if errors.Is(err, ErrConfigHeadConflict) && ctx.Err() == nil {
			// another writer's head landed first, as the save that follows a removal does: start over on that one
			continue
		}
		// the write was refused: start over only where the generation moved, which is what the write gate refuses
		// a stale one for; anything else waits for the next pass
		next, generationErr := self.args.Generation(ctx)
		if generationErr != nil || next == generation {
			break
		}
	}
	return false, fmt.Errorf("%w: %w", ErrBridgeShareSignerRenew, failed)
}

// The config's generation as this device holds it, and whether the share is due at it.
func (self *BridgeShareSignerRenewer) look(ctx context.Context, shareId Id, failed error) (uint64, bool, error) {
	generation, err := self.args.Generation(ctx)
	if err != nil || generation == 0 {
		return 0, false, fmt.Errorf("%w: the config's generation: %w", ErrBridgeShareSignerRenew, errors.Join(err, failed))
	}
	due, err := self.due(ctx, shareId, generation)
	return generation, due, err
}

// Whether the share's file is of generation and its cert runs to the share's end, so a new one would end no later.
func (self *BridgeShareSignerRenewer) endsWithShare(ctx context.Context, shareId Id, generation uint64, endsMs int64) bool {
	if endsMs == 0 {
		return false
	}
	use := self.held(ctx, shareId)
	return use != nil && generation <= use.Generation && endsMs <= use.NotAfterMs
}

// The share's file as the newest verified head holds it, nil for none that reads.
func (self *BridgeShareSignerRenewer) held(ctx context.Context, shareId Id) *BridgeShareSignerFile {
	state := self.args.Config.State()
	if state == nil || state.Base() == nil {
		return nil
	}
	head, err := self.args.Heads.ReadConfigHead(ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		return nil
	}
	use, err := ReadBridgeShareSigner(head, shareId)
	if err != nil {
		return nil
	}
	return use
}

// Whose word on the share the file that stands takes.
func (self *BridgeShareSignerRenewer) vouchers(ctx context.Context, shareId Id) []*bridge.BridgeShareVoucher {
	if use := self.held(ctx, shareId); use != nil {
		return use.Vouchers
	}
	return nil
}

// One pass over every share this device holds the ShareKey of. Answers the shares renewed, and the passes that failed
// joined. A renewal that panics is one that did not land, as is a listing: the other shares are renewed all the same, and
// Run tries again, or every share this device renews would end with its signer's cert.
func (self *BridgeShareSignerRenewer) RenewAll(ctx context.Context) ([]Id, error) {
	shareIds := []Id{}
	if err := self.contain(func() (err error) {
		shareIds, err = self.args.Keyring.Shares(ctx)
		return err
	}); err != nil {
		return nil, err
	}
	renewed := []Id{}
	var failed error
	for _, shareId := range shareIds {
		landed := false
		err := self.contain(func() (err error) {
			landed, err = self.Renew(ctx, shareId)
			return err
		})
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if landed {
			renewed = append(renewed, shareId)
		}
	}
	return renewed, failed
}

// Runs part of a pass, a panic in it answered as a renewal that did not land.
func (self *BridgeShareSignerRenewer) contain(run func() error) (err error) {
	defer func() {
		if panicked := recover(); panicked != nil {
			self.log.Errorf("bridge share signers: a renewal panicked: %v\n%s", panicked, debug.Stack())
			err = fmt.Errorf("%w: it panicked", ErrBridgeShareSignerRenew)
		}
	}()
	return run()
}

// Runs passes each RenewInterval, and at once at each signal of wake, a new generation's, until ctx ends. A failed
// pass is logged by its shares' ids and tried again after RenewRetryInterval, doubling at each further failure up to
// RenewRetryMaxInterval. No pass starts once ctx has ended, a wake or a timer taken as it ended included, so no due share
// certifies a seed on the dead context that never lands; an ended ctx asks the clock for nothing.
func (self *BridgeShareSignerRenewer) Run(ctx context.Context, wake <-chan struct{}) {
	// select takes any of its ready cases at random: a wake or a timer taken as ctx ended reads as the end
	retryInterval := time.Duration(0)
	for ctx.Err() == nil {
		interval := self.settings.RenewInterval
		_, err := self.RenewAll(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			self.log.Warningf("bridge share signers: a renewal did not land: %v", err)
			retryInterval = min(max(2*retryInterval, self.settings.RenewRetryInterval), self.settings.RenewRetryMaxInterval)
			interval = min(interval, retryInterval)
		} else {
			retryInterval = 0
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-self.clock.After(interval):
		}
	}
}
