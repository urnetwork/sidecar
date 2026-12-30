//go:build !ios_extension && !sidecar_http

// The device's side of making a pre-approved auth key (START-3; §7.8, §7.9's Delegation row, D-TEAM-22, D-TEAM-30):
// after api minted the key, the device that asked for it signs the Delegation the key admits by and joins the key's
// client-only #<bundle>.
//
//	who      the person's confirmed act on a member device of somebody who may change the access policy, by a role of the
//	         network's or of the Team's own, and may apply each of the key's tags, which the log's rule judges and
//	         PreApprovalRefusal says before a key is minted; never MCP, a hook or an admin token (D-CORE-13, QD-2030)
//	what     exactly the key's: its tags, one at least, its uses as max_admits, and a not_after no later than its expiry,
//	         inside the log's 90 days
//	seeds    two fresh seeds, the double signing key's and the X-Wing reader key's (NewPreApproval). The public halves go
//	         into the statement; the seeds are in the answer alone and are erased here whatever the outcome, so a
//	         Delegation whose bundle nobody got, for an act that failed after it was posted, admits nothing
//	apart    who shows the key makes the seeds: an app that follows a daemon, and ur, send it the public halves alone
//	         (SignPreApproval) and join the bundle themselves, so no secret passes the daemon's socket either way
//	order    the Delegation lands and this device reads it back before a bundle names it, so the anchor's head holds it;
//	         then its DelegationWraps are written, best effort, since a holder answers the agent's late ask otherwise
//	store    hosted, or a Community network's store indexer's, whose holder the bundle names. An island is one device's
//	         own store, which no device's join takes (storage_join.go), so a key made on one is refused: its device would
//	         enroll and wait for a store it never finds
//
// The bundle goes to the person and nowhere else: no request, log, record or server gets it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// This device signs no Delegation for the key: its member's role or the tags' owners do not let it, the key has no
	// tag, or the network's store is an island. Nothing was signed.
	ErrPreApprovalRefused = errors.New("this device cannot pre-approve the auth key")
	// The network's storage is on this device alone, which no other device joins (ErrPreApprovalRefused).
	ErrPreApprovalStorage = fmt.Errorf("%w: this device alone keeps its storage, and no other device joins it: choose a device that keeps the network's storage first", ErrPreApprovalRefused)
	// No verified log runs here, or the Delegation did not land in time. Whatever was posted admits nothing.
	ErrPreApprovalUnavailable = errors.New("the pre-approval could not be signed now")
)

// Tunables of a pre-approval.
type PreApprovalSettings struct {
	// How long it waits to read its Delegation back from the log: 60 s, a follow's round trips with room.
	LandTimeout time.Duration
	// How long it writes the Delegation's wraps before it leaves them to a late ask: 30 s.
	DeliverTimeout time.Duration
	// How far inside the log's longest lifetime a Delegation ends, for a sequencer whose clock runs behind api's: 10 min,
	// so a key of the full 90 days is admitted by minutes less.
	LifetimeMargin time.Duration
	// How many Delegations it signs when one is refused at a tip that moved past its pin: 3. Non-positive signs one.
	SignAttemptCount int
}

// The defaults, a fresh value each call.
func DefaultPreApprovalSettings() *PreApprovalSettings {
	return &PreApprovalSettings{
		LandTimeout:      60 * time.Second,
		DeliverTimeout:   30 * time.Second,
		LifetimeMargin:   10 * time.Minute,
		SignAttemptCount: 3,
	}
}

// The auth key api minted, as its device pre-approves it.
type PreApprovalArgs struct {
	// ur-authkey-<id>-<secret>, without a bundle.
	AuthKey string
	// The key's tags, uses and expiry.
	TagIds   []Id
	MaxUses  int
	NotAfter time.Time
	// Nil is the defaults.
	Settings *PreApprovalSettings
}

// What a key's Delegation says, beside who signs it: the public halves of the key's seeds, and no secret.
type PreApprovalStatement struct {
	SigningPublicKey []byte
	ReaderPublicKey  []byte
	// The key's tags, uses and expiry.
	TagIds   []Id
	MaxUses  int
	NotAfter time.Time
	// Nil is the defaults.
	Settings *PreApprovalSettings
	// What a browser's sheet says of the key beside the statement's own lines.
	facts []*ApprovalLine
}

// A Delegation that landed: what its key's bundle says beside the seeds.
type PreApprovalSigned struct {
	DelegationId  []byte
	GenesisSha256 []byte
	HeadVersion   uint64
	HeadChain     []byte
	// The Community network's store indexer, empty for a hosted store.
	HolderSidecarId []byte
}

// A key's pre-approval in the making, with its secrets, which Erase clears.
type PreApproval struct {
	args   *PreApprovalArgs
	bundle *AuthKeyBundle
	signs  *PreApprovalStatement
}

// Fresh seeds for the key api minted. The caller erases it whatever comes of it.
func NewPreApproval(args *PreApprovalArgs) (*PreApproval, error) {
	if args == nil {
		return nil, errPreApprovalNoKey
	}
	if err := checkMintedAuthKey(args.AuthKey); err != nil {
		return nil, err
	}
	return newPreApproval(args)
}

var errPreApprovalNoKey = fmt.Errorf("%w: it is no key api minted", ErrPreApprovalRefused)

// Refuses what is no key as api mints one.
func checkMintedAuthKey(authKey string) error {
	if strings.Contains(authKey, authKeyBundleSeparator) {
		return errPreApprovalNoKey
	}
	if _, err := parseAuthKeyBearer(authKey); err != nil {
		return errPreApprovalNoKey
	}
	return nil
}

// Fresh seeds for a key that api may still have to mint (authKeyFor).
func newPreApproval(args *PreApprovalArgs) (*PreApproval, error) {
	if args.MaxUses < 1 || int64(math.MaxUint32) < int64(args.MaxUses) {
		return nil, errPreApprovalNoKey
	}
	approval := &PreApproval{args: args, bundle: &AuthKeyBundle{
		DelegationSigningSeed: make([]byte, authKeySeedByteCount),
		DelegationReaderSeed:  make([]byte, authKeySeedByteCount),
	}}
	if err := approval.fill(); err != nil {
		approval.Erase()
		return nil, err
	}
	return approval, nil
}

// Makes the key's secret seeds and what is derived from them, on this device, so that they never reach api.
func (self *PreApproval) fill() error {
	for _, seed := range [][]byte{self.bundle.DelegationSigningSeed, self.bundle.DelegationReaderSeed} {
		if _, err := rand.Read(seed); err != nil {
			return fmt.Errorf("%w: no randomness", ErrPreApprovalUnavailable)
		}
	}
	testHookSecret("delegation_signing_seed", self.bundle.DelegationSigningSeed)
	testHookSecret("delegation_reader_seed", self.bundle.DelegationReaderSeed)
	signingKey, err := bridge.NewSigningKey(self.bundle.DelegationSigningSeed)
	if err != nil {
		return fmt.Errorf("%w: no signing key", ErrPreApprovalUnavailable)
	}
	readerKey, err := LoadGkmDelegationKey(self.bundle.DelegationReaderSeed)
	if err != nil {
		return fmt.Errorf("%w: no reader key", ErrPreApprovalUnavailable)
	}
	for _, tagId := range self.args.TagIds {
		self.bundle.TagIds = append(self.bundle.TagIds, tagId.Bytes())
	}
	self.signs = &PreApprovalStatement{
		SigningPublicKey: signingKey.PublicKey(),
		ReaderPublicKey:  readerKey.PublicKey().Bytes(),
		TagIds:           self.args.TagIds,
		MaxUses:          self.args.MaxUses,
		NotAfter:         self.args.NotAfter,
		Settings:         self.args.Settings,
	}
	return nil
}

// What the device that approves signs. It holds no secret.
func (self *PreApproval) Statement() *PreApprovalStatement { return self.signs }

// The key with its #<bundle>, a secret for the person alone.
func (self *PreApproval) AuthKey(signed *PreApprovalSigned) (string, error) {
	return self.authKeyFor(self.args.AuthKey, signed)
}

// AuthKey for a key that api minted once the statement was signed.
func (self *PreApproval) authKeyFor(authKey string, signed *PreApprovalSigned) (string, error) {
	if err := checkMintedAuthKey(authKey); err != nil {
		return "", err
	}
	if signed == nil {
		return "", fmt.Errorf("%w: nothing was signed", ErrPreApprovalUnavailable)
	}
	self.bundle.GenesisSha256 = bytes.Clone(signed.GenesisSha256)
	self.bundle.HeadVersion, self.bundle.HeadChain = signed.HeadVersion, bytes.Clone(signed.HeadChain)
	self.bundle.DelegationId, self.bundle.HolderSidecarId = bytes.Clone(signed.DelegationId), bytes.Clone(signed.HolderSidecarId)
	return formatAuthKey(authKey, self.bundle)
}

// Clears the seeds.
func (self *PreApproval) Erase() { self.bundle.Erase() }

// Why this device could not pre-approve a key of tagIds at its newest verified state, nil where it could: asked before a
// key is minted. The log's rule is the authority (configCheckDelegation).
func (self *Sidecar) PreApprovalRefusal(tagIds []Id) error {
	_, identity, state, err := self.preApprovalSources()
	if err != nil {
		return err
	}
	return preApprovalRefusal(state, identity.SidecarId, tagIds, self.statementTime())
}

// The follower's sources, this device and the newest verified state.
func (self *Sidecar) preApprovalSources() (*ForwardingSetupSources, *SidecarIdentity, *ConfigState, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrPreApprovalUnavailable, ErrSidecarNoIdentity)
	}
	setup, identity, err := self.forwardingSetupFor(identity.NetworkId)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: no verified log is followed here", ErrPreApprovalUnavailable)
	}
	state := setup.sources.Config.State()
	if state == nil {
		return nil, nil, nil, fmt.Errorf("%w: no verified log is followed here", ErrPreApprovalUnavailable)
	}
	if self.StorageMode() == StorageModeIsland {
		return nil, nil, nil, ErrPreApprovalStorage
	}
	return setup.sources, identity, state, nil
}

// Why sidecarId makes no key for tagIds at now, nil where it does: by the log's own rules the key would admit nobody, or
// the device's person never agreed to it, which the log does not ask of a Delegation's signer (approvalCapable).
func preApprovalRefusal(state *ConfigState, sidecarId Id, tagIds []Id, now time.Time) error {
	if len(tagIds) == 0 {
		return fmt.Errorf("%w: it admits tagged devices alone, so the key needs a tag", ErrPreApprovalRefused)
	}
	acl, err := state.Acl()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPreApprovalUnavailable, err)
	}
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}}
	if _, ok := state.anyMemberDevice(signers, now.UnixMilli(), func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		if !state.Rights(memberId).Has(MemberRightPolicy) {
			return false
		}
		for _, tagId := range tagIds {
			if !state.canApplyTag(acl, signerId, tagId) {
				return false
			}
		}
		return true
	}); !ok {
		return fmt.Errorf("%w: it takes somebody who may change the access policy and owns each of its tags", ErrPreApprovalRefused)
	}
	// the key admits what this device's own signature on an admission would (AdmissionSigning), so no more than that
	if !state.approvalCapable(sidecarId) {
		return fmt.Errorf("%w: another device of yours has to confirm this one first", ErrPreApprovalRefused)
	}
	return nil
}

// Signs and files the Delegation of the auth key api minted, and answers the key with its #<bundle>, a secret the person
// is shown once. Refused without the person's confirmation, and with the presence check the log asks run by check.
// ErrPreApprovalRefused and ErrPreApprovalUnavailable, or the act's own error; none holds any of the key. The caller
// revokes the key at api where this fails.
func (self *Sidecar) PreApproveAuthKey(ctx context.Context, args *PreApprovalArgs, origin SidecarActOrigin, check SidecarPresenceCheck) (string, error) {
	if origin != SidecarActConfirmed {
		return "", ErrSidecarActMode
	}
	approval, err := NewPreApproval(args)
	if err != nil {
		return "", err
	}
	defer approval.Erase()
	signed, err := self.SignPreApproval(ctx, approval.Statement(), origin, check)
	if err != nil {
		return "", err
	}
	return approval.AuthKey(signed)
}

// Signs and files a key's Delegation for whoever made its seeds, and answers what the key's bundle takes from it, which
// is no secret. Refused without the person's confirmation, as PreApproveAuthKey is.
//
// Whoever has the key brings devices in for as long as it lasts, so the person's unlock comes before it (owner decision
// 1611). Where this device has an approval key the log asks for that key's countersignature (configPresenceCovers), and api
// and every device refuse the statement without it. A computer without one asks by what ctx carries, as for a device that
// is let in (letsInDevice). A browser signs nothing without the person's passkey.
func (self *Sidecar) SignPreApproval(ctx context.Context, statement *PreApprovalStatement, origin SidecarActOrigin, check SidecarPresenceCheck) (*PreApprovalSigned, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if statement == nil || statement.MaxUses < 1 || int64(math.MaxUint32) < int64(statement.MaxUses) ||
		len(statement.SigningPublicKey) != bridge.SigningPublicKeySize || len(statement.ReaderPublicKey) != configXwingPublicKeyByteCount {
		return nil, fmt.Errorf("%w: it is no key's statement", ErrPreApprovalRefused)
	}
	settings := statement.Settings
	if settings == nil {
		settings = DefaultPreApprovalSettings()
	}
	sources, identity, state, err := self.preApprovalSources()
	if err != nil {
		return nil, err
	}
	now := self.statementTime()
	if err := preApprovalRefusal(state, identity.SidecarId, statement.TagIds, now); err != nil {
		return nil, err
	}
	notAfter := statement.NotAfter
	if latest := now.Add(state.delegationMaxLifetime() - settings.LifetimeMargin); latest.Before(notAfter) {
		notAfter = latest
	}
	if !now.Before(notAfter) {
		return nil, fmt.Errorf("%w: it has expired", ErrPreApprovalRefused)
	}
	delegation := &protocol.Delegation{
		Pubkey:               statement.SigningPublicKey,
		ReaderXwingPublicKey: statement.ReaderPublicKey,
		MaxAdmits:            uint32(statement.MaxUses),
		NotAfter:             notAfter.UnixMilli(),
	}
	for _, tagId := range statement.TagIds {
		delegation.TagIds = append(delegation.TagIds, tagId.Bytes())
	}
	delegationId, at, err := self.filePreApproval(ctx, statement, delegation, settings, check)
	if err != nil {
		return nil, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, settings.LandTimeout)
	defer cancel()
	state, err = sources.Config.WaitFor(waitCtx, at.GetVersion())
	if err != nil {
		return nil, fmt.Errorf("%w: its Delegation was not read back: %w", ErrPreApprovalUnavailable, err)
	}
	if row := state.Delegation(delegationId); row == nil || row.GetEndedAt() != 0 {
		// sequenced and refused by the rule, which every reader holds alike
		return nil, fmt.Errorf("%w: the log refused its Delegation", ErrPreApprovalRefused)
	}
	if sources.DeliverDelegationWraps != nil {
		deliverCtx, cancel := context.WithTimeout(ctx, settings.DeliverTimeout)
		defer cancel()
		if err := sources.DeliverDelegationWraps(deliverCtx, delegationId); err != nil {
			self.log.Infof("[identity]a new Delegation's wraps wait for a late ask: %s", err)
		}
	}
	pin := state.Pin()
	signed := &PreApprovalSigned{
		DelegationId:  delegationId,
		GenesisSha256: bytes.Clone(state.genesisChain[:]),
		HeadVersion:   pin.GetVersion(),
		HeadChain:     bytes.Clone(pin.GetChain()),
	}
	if mode, holderId, _ := self.storageModeAndHolder(); mode == StorageModeNetwork && holderId != nil {
		signed.HolderSidecarId = holderId.Bytes()
	}
	return signed, nil
}

// Files the Delegation of statement and answers its id and its entry: a refusal at a tip that moved past its pin signs anew.
func (self *Sidecar) filePreApproval(ctx context.Context, statement *PreApprovalStatement, delegation *protocol.Delegation, settings *PreApprovalSettings, check SidecarPresenceCheck) ([]byte, *bridge.AuthPin, error) {
	// a computer's person is asked once, however often it is signed
	ctx = self.letsInDevice(ctx, sidecarLetIn{authKeyCount: statement.MaxUses}, nil)
	for attempt := 1; ; attempt += 1 {
		act, err := self.newAct(SidecarActConfirmed)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrPreApprovalUnavailable, err)
		}
		act.keyed, act.adds = self.asksInBrowser(), statement.facts
		act.ready = func() error {
			// their role can move while they are asked
			return self.PreApprovalRefusal(statement.TagIds)
		}
		if err := act.Add(bridge.SignedType_SIGNED_DELEGATION, delegation); err != nil {
			return nil, nil, err
		}
		if _, covered, err := act.CountersignedBytes(); err != nil {
			return nil, nil, err
		} else if covered && check == nil {
			return nil, nil, ErrSidecarActPresence
		}
		pins, err := act.Run(ctx, check)
		if err != nil {
			apiErr := &SidecarApiError{}
			if errors.Is(err, ErrSidecarActRefused) && errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict && attempt < settings.SignAttemptCount {
				continue
			}
			return nil, nil, fmt.Errorf("%w: %w", ErrPreApprovalUnavailable, err)
		}
		signed := act.Signed()
		if len(signed) != 1 || len(pins) != 1 || pins[0] == nil {
			return nil, nil, fmt.Errorf("%w: its Delegation's post answered no entry", ErrPreApprovalUnavailable)
		}
		delegationId, err := DelegationId(signed[0])
		if err != nil {
			return nil, nil, err
		}
		return delegationId[:], pins[0], nil
	}
}
