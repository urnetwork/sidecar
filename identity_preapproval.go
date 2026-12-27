//go:build !ios_extension && !sidecar_http

// The device's side of making a pre-approved auth key (START-3; §7.8, §7.9's Delegation row, D-TEAM-22, D-TEAM-30):
// after api minted the key, the device that asked for it signs the Delegation the key admits by and joins the key's
// client-only #<bundle>.
//
//	who      the person's confirmed act on a member device of an Owner, Admin or Network admin that may apply each of the
//	         key's tags, which the log's rule judges and PreApprovalRefusal says before a key is minted; never MCP, a hook
//	         or an admin token (D-CORE-13, QD-2030)
//	what     exactly the key's: its tags, one at least, its uses as max_admits, and a not_after no later than its expiry,
//	         inside the log's 90 days
//	seeds    two fresh seeds, the double signing key's and the X-Wing reader key's. The public halves go into the
//	         statement; the seeds are in the answer alone and are erased here whatever the outcome, so a Delegation whose
//	         bundle nobody got, for an act that failed after it was posted, admits nothing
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
		return nil, nil, nil, fmt.Errorf("%w: this device alone keeps its storage, and no other device joins it: choose a device that keeps the network's storage first", ErrPreApprovalRefused)
	}
	return setup.sources, identity, state, nil
}

// Why a key minted by sidecarId for tagIds would admit nobody at now, by the log's own rules; nil where it admits.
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
		switch role {
		case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
		default:
			return false
		}
		for _, tagId := range tagIds {
			if !acl.CanApplyTag(signerId, tagId) {
				return false
			}
		}
		return true
	}); !ok {
		return fmt.Errorf("%w: it takes an Owner, Admin or Network admin who owns each of its tags", ErrPreApprovalRefused)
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
	if args == nil || strings.Contains(args.AuthKey, authKeyBundleSeparator) || args.MaxUses < 1 || int64(math.MaxUint32) < int64(args.MaxUses) {
		return "", fmt.Errorf("%w: it is no key api minted", ErrPreApprovalRefused)
	}
	if _, err := parseAuthKeyBearer(args.AuthKey); err != nil {
		return "", fmt.Errorf("%w: it is no key api minted", ErrPreApprovalRefused)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultPreApprovalSettings()
	}
	sources, identity, state, err := self.preApprovalSources()
	if err != nil {
		return "", err
	}
	now := self.statementTime()
	if err := preApprovalRefusal(state, identity.SidecarId, args.TagIds, now); err != nil {
		return "", err
	}
	notAfter := args.NotAfter
	if latest := now.Add(state.delegationMaxLifetime() - settings.LifetimeMargin); latest.Before(notAfter) {
		notAfter = latest
	}
	if !now.Before(notAfter) {
		return "", fmt.Errorf("%w: it has expired", ErrPreApprovalRefused)
	}

	bundle := &AuthKeyBundle{
		DelegationSigningSeed: make([]byte, authKeySeedByteCount),
		DelegationReaderSeed:  make([]byte, authKeySeedByteCount),
	}
	defer bundle.Erase()
	for _, seed := range [][]byte{bundle.DelegationSigningSeed, bundle.DelegationReaderSeed} {
		if _, err := rand.Read(seed); err != nil {
			return "", fmt.Errorf("%w: no randomness", ErrPreApprovalUnavailable)
		}
	}
	testHookSecret("delegation_signing_seed", bundle.DelegationSigningSeed)
	testHookSecret("delegation_reader_seed", bundle.DelegationReaderSeed)
	signingKey, err := bridge.NewSigningKey(bundle.DelegationSigningSeed)
	if err != nil {
		return "", fmt.Errorf("%w: no signing key", ErrPreApprovalUnavailable)
	}
	readerKey, err := LoadGkmDelegationKey(bundle.DelegationReaderSeed)
	if err != nil {
		return "", fmt.Errorf("%w: no reader key", ErrPreApprovalUnavailable)
	}
	delegation := &protocol.Delegation{
		Pubkey:               signingKey.PublicKey(),
		ReaderXwingPublicKey: readerKey.PublicKey().Bytes(),
		MaxAdmits:            uint32(args.MaxUses),
		NotAfter:             notAfter.UnixMilli(),
	}
	for _, tagId := range args.TagIds {
		delegation.TagIds = append(delegation.TagIds, tagId.Bytes())
		bundle.TagIds = append(bundle.TagIds, tagId.Bytes())
	}
	delegationId, at, err := self.filePreApproval(ctx, delegation, settings, check)
	if err != nil {
		return "", err
	}
	waitCtx, cancel := context.WithTimeout(ctx, settings.LandTimeout)
	defer cancel()
	state, err = sources.Config.WaitFor(waitCtx, at.GetVersion())
	if err != nil {
		return "", fmt.Errorf("%w: its Delegation was not read back: %w", ErrPreApprovalUnavailable, err)
	}
	if row := state.Delegation(delegationId); row == nil || row.GetEndedAt() != 0 {
		// sequenced and refused by the rule, which every reader holds alike
		return "", fmt.Errorf("%w: the log refused its Delegation", ErrPreApprovalRefused)
	}
	if sources.DeliverDelegationWraps != nil {
		deliverCtx, cancel := context.WithTimeout(ctx, settings.DeliverTimeout)
		defer cancel()
		if err := sources.DeliverDelegationWraps(deliverCtx, delegationId); err != nil {
			self.log.Infof("[identity]a new Delegation's wraps wait for a late ask: %s", err)
		}
	}
	pin := state.Pin()
	bundle.GenesisSha256 = bytes.Clone(state.genesisChain[:])
	bundle.HeadVersion, bundle.HeadChain = pin.GetVersion(), bytes.Clone(pin.GetChain())
	bundle.DelegationId = delegationId
	if mode, holderId, _ := self.storageModeAndHolder(); mode == StorageModeNetwork && holderId != nil {
		bundle.HolderSidecarId = holderId.Bytes()
	}
	return formatAuthKey(args.AuthKey, bundle)
}

// Files the Delegation and answers its id and its entry: a refusal at a tip that moved past its pin signs anew.
func (self *Sidecar) filePreApproval(ctx context.Context, delegation *protocol.Delegation, settings *PreApprovalSettings, check SidecarPresenceCheck) ([]byte, *bridge.AuthPin, error) {
	for attempt := 1; ; attempt += 1 {
		act, err := self.newAct(SidecarActConfirmed)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrPreApprovalUnavailable, err)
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
