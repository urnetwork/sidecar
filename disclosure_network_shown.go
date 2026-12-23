//go:build !ios_extension && !sidecar_http && !js

// Exact network disclosure acknowledgments from the native app's settings. The opening review
// pins the signed member, committed enrollment, config writer and ref, and the policy behind the
// displayed text. The existing acknowledgment code supplies the signed statement and ACL edit.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A write was admitted but its publication could not be confirmed. Reopen the disclosures to check.
var ErrNetworkDisclosureUnconfirmed = errors.New("network disclosure acknowledgment outcome is uncertain. Reopen the network disclosures to check")

// An immutable review for the active app enrollment and one signed policy.
type ComputeNetworkDisclosureReview struct {
	scope    *MemberTeamScope
	actor    *computeNetworkDisclosureActor
	api      *SidecarApi
	store    *ComputePolicyStore
	snapshot *computeDisclosureSnapshot
	locale   string
}

// Opens the texts an expected Owner or Admin may acknowledge on this app's enrolled device.
func (self *Sidecar) CaptureNetworkDisclosureReview(ctx context.Context, expectedNetworkId, expectedMemberId Id,
	expectedGeneration int64, locale string) (*ComputeNetworkDisclosureReview, *ComputeDisclosureList, error) {
	return self.captureNetworkDisclosureReviewFrom(ctx, self.CaptureMemberTeamScope, expectedNetworkId, expectedMemberId,
		expectedGeneration, locale)
}

// CaptureNetworkDisclosureReview over the member scope capture reads.
func (self *Sidecar) captureNetworkDisclosureReviewFrom(ctx context.Context, capture memberTeamScopeCapture,
	expectedNetworkId, expectedMemberId Id, expectedGeneration int64, locale string) (*ComputeNetworkDisclosureReview, *ComputeDisclosureList, error) {
	scope, err := capture(ctx, expectedMemberId)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNetworkDisclosureRefused, err)
	}
	identity := scope.owner.identity
	if identity.NetworkId != expectedNetworkId || expectedGeneration <= 0 || identity.Generation != expectedGeneration {
		return nil, nil, ErrNetworkDisclosureRefused
	}
	actor, err := self.computeNetworkDisclosureActor(ctx)
	if err != nil {
		return nil, nil, err
	}
	memberId, err := actor.admin()
	if err != nil {
		return nil, nil, err
	}
	if memberId != expectedMemberId || actor.sidecarId != identity.SidecarId || actor.state != scope.state ||
		actor.writer.args.Client != scope.client || actor.writer.args.SidecarId != identity.SidecarId {
		return nil, nil, ErrNetworkDisclosureRefused
	}
	if _, ok := actor.writer.args.Heads.(networkDisclosureCheckedRef); !ok {
		return nil, nil, fmt.Errorf("%w: the native config writer cannot guard the confirmed edit", ErrNetworkDisclosureRefused)
	}
	api, ok := actor.writer.args.Publisher.(*SidecarApi)
	if !ok || api == nil {
		return nil, nil, fmt.Errorf("%w: the config writer cannot guard native API publication", ErrNetworkDisclosureRefused)
	}
	store, err := self.ComputePolicyStore()
	if err != nil {
		return nil, nil, err
	}
	snapshot, err := actor.registry.current()
	if err != nil {
		return nil, nil, err
	}
	network, err := self.ComputeNetworkDisclosures()
	if err != nil {
		return nil, nil, err
	}
	entries, err := network.Entries(ctx)
	if err != nil {
		return nil, nil, err
	}
	entriesById := make(map[string]*ComputeNetworkDisclosure, len(entries))
	for _, entry := range entries {
		entriesById[entry.Id] = entry
	}
	review := &ComputeNetworkDisclosureReview{scope: scope, actor: actor, api: api, store: store, snapshot: snapshot, locale: locale}
	list := &ComputeDisclosureList{
		PolicyVersion: snapshot.policy.Version,
		Locale:        computeDisclosureLocaleTag(locale, actor.registry.Settings()),
		Disclosures:   []*ComputeDisclosureView{},
	}
	for _, disclosure := range snapshot.disclosures {
		if computeNetworkDisclosureCovers(disclosure.Id) {
			view := NewComputeDisclosureView(disclosure, locale)
			view.Network = entriesById[view.Id]
			list.Disclosures = append(list.Disclosures, view)
		}
	}
	if err := review.Current(ctx); err != nil {
		return nil, nil, err
	}
	return review, list, nil
}

// Checks the original enrollment, config and platform policy without reopening storage.
func (self *ComputeNetworkDisclosureReview) Current(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self == nil || self.scope == nil || self.actor.writer.ctx.Err() != nil || self.scope.client.ConfirmedWriter() != self.actor.writer ||
		!self.scope.Current() {
		return fmt.Errorf("%w: the network disclosure review's enrollment or signed config changed", ErrNetworkDisclosureRefused)
	}
	if !networkDisclosureApiClientMatches(self.scope.owner.identity, self.api.currentByJwt()) {
		return fmt.Errorf("%w: the config API's enrolled client changed", ErrNetworkDisclosureRefused)
	}
	state := self.store.snapshot()
	if state.newest != self.snapshot.policy || state.highestSeen != self.snapshot.policy.Version {
		return ErrDisclosureChanged
	}
	return ctx.Err()
}

// Checks whether a completed acknowledgment can still notify its opening app enrollment.
// Its own successful BASE advances config, so notification checks enrollment independently.
func (self *ComputeNetworkDisclosureReview) EnrollmentCurrent() bool {
	if self == nil || self.scope == nil {
		return false
	}
	scope := self.scope
	owner, err := scope.host.connectionStatusOwner()
	if err != nil || !scope.owner.matches(owner) || scope.host.runningGeneration() != scope.generation {
		return false
	}
	select {
	case <-scope.instanceChanged:
		return false
	case <-scope.followerChanged:
		return false
	default:
		return true
	}
}

// Records precisely the text from this review after confirmation in the opening app sign-in.
func (self *ComputeNetworkDisclosureReview) AckShown(ctx context.Context, shown ComputeDisclosureShown,
	origin SidecarActOrigin, appCurrent func() bool) (*bridge.AuthPin, error) {
	if err := computeNetworkDisclosureActRefusal(origin, false); err != nil {
		return nil, err
	}
	// A multipart push can check several requests concurrently. Its own checks must not contend for
	// the enrollment or sign-in locks that refuse overlapping changes.
	var admissionLock sync.Mutex
	check := func() error {
		admissionLock.Lock()
		defer admissionLock.Unlock()
		if appCurrent == nil || !appCurrent() {
			return fmt.Errorf("%w: the opening app sign-in changed", ErrNetworkDisclosureRefused)
		}
		return self.Current(ctx)
	}
	if err := check(); err != nil {
		return nil, err
	}
	disclosure, err := self.snapshot.disclosure(shown.Id)
	if err != nil || shown.Version != disclosure.Version() || shown.Revision != disclosure.Revision() ||
		shown.Locale != disclosure.Text(self.locale).Locale {
		return nil, ErrDisclosureChanged
	}
	if !computeNetworkDisclosureCovers(disclosure.Id) {
		return nil, ErrNetworkDisclosureUncovered
	}
	writer := self.actor.writer
	if !writer.publishLock.TryLock() {
		return nil, fmt.Errorf("%w: the config writer is busy", ErrNetworkDisclosureRefused)
	}
	defer writer.publishLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, writer.settings.PublishTimeout)
	defer cancel()
	stopWriter := context.AfterFunc(writer.ctx, cancel)
	defer stopWriter()
	if err := check(); err != nil {
		return nil, err
	}
	pending, err := self.checkRecordedDisclosure(shown)
	if err != nil {
		return nil, err
	}
	return self.ackWithWriterLock(ctx, shown, check, pending)
}

// Refuses to replace a verified newer acknowledgment with this device's older text. The
// opening ref can already contain a pending config edit, so read the exact head the writer
// will compare and save against, including when the verified base has not followed it yet.
func (self *ComputeNetworkDisclosureReview) checkRecordedDisclosure(shown ComputeDisclosureShown) (*bridge.Signed, error) {
	head := self.actor.tip.Head
	document, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	var block *AclComputeBlock
	if document == nil {
		record, err := head.ReadFile(ConfigHeadComputePath)
		if err != nil || record == nil {
			return nil, err
		}
		block, err = ParseAclComputeRecord(record)
		if err != nil {
			return nil, err
		}
	} else {
		policy, err := ParseAclPolicy(document)
		if err != nil {
			return nil, err
		}
		block = policy.Compute
	}
	if block == nil {
		return nil, nil
	}
	for _, entry := range block.Disclosures {
		if entry.Id == shown.Id {
			recorded := computeNetworkDisclosureJudge(self.actor.view, entry, self.actor.registry.Settings())
			if recorded.Taken && (recorded.Version > shown.Version ||
				(recorded.Version == shown.Version && recorded.Revision > shown.Revision)) {
				return nil, fmt.Errorf("%w: the network already acknowledged version %d revision %d", ErrDisclosureChanged, recorded.Version, recorded.Revision)
			}
			// A pending push can already contain this device's verified acknowledgment.
			// A published entry or another device's act is never a retry candidate.
			base := self.actor.state.Base()
			if recorded.Taken && recorded.SidecarId == self.actor.sidecarId && base != nil &&
				self.actor.tip.Version > base.GetConfigVersion() {
				return parseComputeDisclosureAckStatement(entry.Statement)
			}
			return nil, nil
		}
	}
	return nil, nil
}

// Uses a private copy of the writer's arguments while holding the original writer's publication lock.
// Both ACL save layouts keep their ordinary planning, expected-head check, and publication.
func (self *ComputeNetworkDisclosureReview) ackWithWriterLock(ctx context.Context, shown ComputeDisclosureShown,
	check func() error, pending *bridge.Signed) (*bridge.AuthPin, error) {
	writer := self.actor.writer
	identity := self.scope.owner.identity
	args := *writer.args
	sign := args.Sign
	args.Sign = func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return signNetworkDisclosureAs(identity, check, purpose, signedType, func() (*bridge.Signed, error) {
			return sign(purpose, signedType, body)
		})
	}
	var offered atomic.Bool
	admitted := func() { offered.Store(true) }
	ref := &networkDisclosureHeadRef{
		networkDisclosureCheckedRef: args.Heads.(networkDisclosureCheckedRef),
		check:                       check,
		guard:                       self.evsGuard(check),
		admitted:                    admitted,
	}
	args.Heads = ref
	args.Publisher = &networkDisclosureBasePublisher{
		ConfigBasePublisher: args.Publisher, check: check, identity: identity, admitted: admitted,
	}
	scoped := newConfigWriter(ctx, &args)
	defer scoped.cancel()

	actor := *self.actor
	actor.writer = scoped
	actor.now = self.scope.host.clock.Now()
	actor.sign = func(body []byte) (*bridge.Signed, error) {
		// A push can advance the ref before its BASE reaches the enrollment's verified config.
		if err := check(); err != nil {
			return nil, err
		}
		head, version, chain, err := writer.args.Heads.CurrentConfigHead(ctx)
		if err != nil {
			return nil, err
		}
		if head == nil || version != actor.tip.Version || chain != actor.tip.Chain {
			return nil, fmt.Errorf("%w: the reviewed config head changed", ErrDisclosureChanged)
		}
		// Always require the confirmed act to sign under the current enrollment. The
		// identity signature is hedged, so signing the same body again changes its bytes.
		signed, err := signNetworkDisclosureAs(identity, check, ComputeDisclosureAckPurpose, bridge.SignedType_SIGNED_DISCLOSURE_ACK, func() (*bridge.Signed, error) {
			return self.actor.sign(body)
		})
		if err != nil || pending == nil || !bytes.Equal(pending.GetBody(), body) || !bytes.Equal(signed.GetBody(), body) {
			return signed, err
		}
		// Keep the exact pending statement only for the same body, including its full
		// authorization pin. Verify it again under this review's key and signing checks.
		return signNetworkDisclosureAs(identity, check, ComputeDisclosureAckPurpose, bridge.SignedType_SIGNED_DISCLOSURE_ACK, func() (*bridge.Signed, error) {
			return pending, nil
		})
	}
	pin, err := actor.ack(ctx, &ComputeNetworkDisclosureAckArgs{
		Id: shown.Id, Version: shown.Version, Revision: shown.Revision, Locale: shown.Locale, Origin: SidecarActConfirmed,
	})
	// Encrypted segments and multipart staging do not advance the ref. A ref commit or BASE send
	// can take effect even when this call cannot confirm publication.
	if err != nil {
		if pin != nil || offered.Load() {
			return nil, ErrNetworkDisclosureUnconfirmed
		}
		return nil, err
	}
	expected := *self.actor.tip
	if ref.committed != nil {
		expected.Version, expected.Chain = ref.committed.Version, ref.committed.Chain
	}
	if !networkDisclosurePublished(self.scope.client.State(), pin, &expected) {
		return nil, ErrNetworkDisclosureUnconfirmed
	}
	return pin, nil
}

// Requires the verified BASE at the reported pin to name the exact config head this review saved.
func networkDisclosurePublished(state *ConfigState, pin *bridge.AuthPin, expected *ConfigHeadTip) bool {
	if state == nil || pin == nil {
		return false
	}
	at, err := state.StateAt(pin)
	if err != nil {
		return false
	}
	base := at.Base()
	return base != nil && base.GetVersion() == pin.GetVersion() &&
		base.GetConfigVersion() == expected.Version && bytes.Equal(base.GetConfigHeadSha256(), expected.Chain[:])
}

// Confirms that the binding still owns the act and that the resulting signature uses its exact identity key.
func signNetworkDisclosureAs(identity *SidecarIdentity, check func() error, purpose string, signedType bridge.SignedType,
	sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
	if err := check(); err != nil {
		return nil, err
	}
	signed, err := sign()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signed.GetSignerId(), identity.SidecarId.Bytes()) ||
		bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey) != nil {
		return nil, fmt.Errorf("%w: the signing device changed", ErrNetworkDisclosureRefused)
	}
	if err := check(); err != nil {
		return nil, err
	}
	return signed, nil
}

// Binds the prepared push to the opening config repo, signer, client, and verified authorization pin.
// The EVS sender checks again on every request, including after obtaining its token.
func (self *ComputeNetworkDisclosureReview) evsGuard(check func() error) *evsFileWriteGuard {
	identity := self.scope.owner.identity
	repoId := self.scope.state.Genesis().GetConfigRepoId()
	pin := self.scope.state.Pin()
	return &evsFileWriteGuard{
		sign: func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
			if !bytes.Equal(plan.RepoId.Bytes(), repoId) || plan.SignerSidecarId != identity.SidecarId ||
				plan.ClientId != identity.ClientId || !proto.Equal(plan.Auth, pin) {
				return nil, ErrNetworkDisclosureRefused
			}
			return signNetworkDisclosureAs(identity, check, evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, sign)
		},
		beforeSend: func(*EvsStatement) error {
			testHookBarrier("disclosure.network.shown.send.before", identity.NetworkId.String())
			return check()
		},
	}
}

// A ref that can carry the review's guard through to the native EVS signer and sender.
type networkDisclosureCheckedRef interface {
	ConfigHeadRef
	prepareConfigHeadChecked(context.Context, *ConfigHead, uint64, *evsFileWriteGuard, func()) (*ConfigHeadPush, error)
}

// Carries the review's checks from config planning into the native ref.
type networkDisclosureHeadRef struct {
	networkDisclosureCheckedRef
	check     func() error
	guard     *evsFileWriteGuard
	admitted  func()
	committed *ConfigHeadPush
}

// Prepares the writer's expected edit with a guard on the exact push.
func (self *networkDisclosureHeadRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	return self.prepareConfigHeadChecked(ctx, head, version, self.guard, self.admitted)
}

// Rechecks the signed edit before asking the native ref to send it.
func (self *networkDisclosureHeadRef) CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error {
	if err := self.check(); err != nil {
		return err
	}
	if err := self.networkDisclosureCheckedRef.CommitConfigHead(ctx, push); err != nil {
		return err
	}
	self.committed = push
	return nil
}

// Keeps the operation guard on every base publication, including a re-sign at a moved tip.
type networkDisclosureBasePublisher struct {
	ConfigBasePublisher
	check    func() error
	identity *SidecarIdentity
	admitted func()
}

// Checks the identity named by the Core's config API bearer, independently of the app sign-in.
func networkDisclosureApiClientMatches(identity *SidecarIdentity, byJwt string) bool {
	networkId, clientId, ok := sidecarJwtClient(byJwt)
	return ok && networkId == identity.NetworkId && clientId == identity.ClientId
}

// Checks before and at the native API's send admission.
func (self *networkDisclosureBasePublisher) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	beforeSend := func(byJwt string) error {
		if !networkDisclosureApiClientMatches(self.identity, byJwt) {
			return fmt.Errorf("%w: the config API's enrolled client changed", ErrNetworkDisclosureRefused)
		}
		if err := self.check(); err != nil {
			return err
		}
		self.admitted()
		return nil
	}
	return self.ConfigBasePublisher.PublishConfigBase(context.WithValue(ctx, sidecarApiBeforeSendKey{}, beforeSend), base)
}
