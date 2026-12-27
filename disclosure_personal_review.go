//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Identifies the native member and app sign-in opening the review. WithSignIn must recheck the original app
// sign-in and exclude changes to it while use runs. A nil use only checks the sign-in.
type ComputePersonalDisclosureReviewArgs struct {
	NetworkId  Id
	MemberId   Id
	Generation int64
	Locale     string
	WithSignIn func(use func() error) error
}

// Holds the exact personal disclosures shown by one native app sign-in and enrollment. Safe for concurrent use.
type ComputePersonalDisclosureReview struct {
	scope      *MemberTeamScope
	component  *computeDisclosureComponent
	policy     *ComputePolicyStore
	withSignIn func(func() error) error
	store      *MemberHarnessConfig
	place      *memberHarnessConfigPlace
	placeErr   error
	shown      map[string]personalDisclosureShown
}

// Retains one disclosure's displayed tuple, signed text, compute label and acknowledgment requirement.
type personalDisclosureShown struct {
	text  *ComputePolicyDisclosureText
	tuple ComputeDisclosureShown
	label ComputeLabel
	asks  bool
}

// Reads the personal disclosure list for the signed member of this native Core. The review owns only the shown
// tuples from this read and operates on the same local enrollment, marks and vault.
func (self *Sidecar) OpenPersonalComputeDisclosureReview(ctx context.Context, args *ComputePersonalDisclosureReviewArgs) (*ComputePersonalDisclosureReview, *ComputeDisclosureList, error) {
	return self.openPersonalDisclosureReviewFrom(ctx, self.CaptureMemberTeamScope, args)
}

// OpenPersonalComputeDisclosureReview over the member scope capture reads.
func (self *Sidecar) openPersonalDisclosureReviewFrom(ctx context.Context, capture memberTeamScopeCapture,
	args *ComputePersonalDisclosureReviewArgs) (*ComputePersonalDisclosureReview, *ComputeDisclosureList, error) {
	if args == nil || args.NetworkId == (Id{}) || args.Generation <= 0 || args.WithSignIn == nil {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	if err := args.WithSignIn(nil); err != nil {
		return nil, nil, err
	}
	scope, err := capture(ctx, args.MemberId)
	if err != nil {
		return nil, nil, err
	}
	identity := scope.owner.identity
	if scope.owner.replica == nil {
		// the review reads and writes through an app's replica, which a daemon's network has none of
		return nil, nil, ErrMemberTeamScopeRefused
	}
	// The replica keeps its admitted signing identity across child client rotation. Its active identity is the
	// current committed enrollment used for EVS plans, including the new client ID and generation. A daemon's owner
	// has no replica, and the scope pins its enrollment.
	if identity.NetworkId != args.NetworkId || identity.Generation != args.Generation ||
		(scope.owner.replica != nil && !connectionStatusIdentityMatches(identity, scope.owner.replica.activeIdentity())) {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	component, err := self.computeDisclosures()
	if err != nil {
		return nil, nil, err
	}
	policy, err := self.ComputePolicyStore()
	if err != nil {
		return nil, nil, err
	}
	review := &ComputePersonalDisclosureReview{
		scope: scope, component: component, policy: policy, withSignIn: args.WithSignIn,
		shown: map[string]personalDisclosureShown{},
	}
	review.store, review.place, review.placeErr = personalDisclosureVault(scope, args.MemberId)
	list, err := review.read(ctx, args.Locale)
	if err != nil {
		return nil, nil, err
	}
	return review, list, nil
}

// Resolves the member's vault from the captured verified config and exactly its native replica's EVS client.
func personalDisclosureVault(scope *MemberTeamScope, memberId Id) (*MemberHarnessConfig, *memberHarnessConfigPlace, error) {
	store, err := scope.host.MemberHarnessConfig()
	if err != nil {
		return nil, nil, err
	}
	authority, err := NewMemberHarnessConfigAuthority(scope.state)
	if err != nil {
		return nil, nil, err
	}
	sidecarId := scope.owner.identity.SidecarId
	if member, ok := authority.Member(sidecarId); !ok || member != memberId {
		return nil, nil, ErrMemberTeamScopeRefused
	}
	vaultId, ok := authority.Vault(memberId)
	if !ok {
		return nil, nil, recordVaultWaiting(NewRecordAuthView(scope.state), sidecarId, ErrHarnessConfigNoVault)
	}
	evs := scope.evs()
	if evs == nil {
		return nil, nil, ErrHarnessConfigUnavailable
	}
	return store, &memberHarnessConfigPlace{
		authority: authority, sidecarId: sidecarId, memberId: memberId, vaultId: vaultId, vault: evs.Repo(vaultId),
	}, nil
}

// Reports whether the opening app and enrolled member still own this review.
func (self *ComputePersonalDisclosureReview) Current() bool {
	return self.WithCurrent(nil) == nil
}

// Selects a result or its recipients while the original app and member still own the review. Use may take
// no locks belonging to the Core or app sign-in, and must return before any external callback is invoked.
func (self *ComputePersonalDisclosureReview) WithCurrent(use func() error) error {
	if self == nil || self.withSignIn == nil {
		return ErrMemberTeamScopeRefused
	}
	return self.withSignIn(func() error { return self.scope.withCurrent(use) })
}

// Reads against the captured vault and signed policy, seeding any new marks under the same actor.
func (self *ComputePersonalDisclosureReview) read(ctx context.Context, locale string) (*ComputeDisclosureList, error) {
	snapshot, err := self.component.registry.current()
	if err != nil {
		return nil, err
	}
	if err := self.withCurrent(ctx, snapshot, nil); err != nil {
		return nil, err
	}
	var versions map[string]uint32
	completeCoverage := false
	if self.place != nil {
		config, err := self.store.readAt(ctx, self.place)
		if err == nil {
			acks := readComputeDisclosureAcks(config)
			versions = acks.Versions
			completeCoverage = acks.Gap == "" &&
				(acks.Source == MemberHarnessConfigSourceFile || acks.Source == MemberHarnessConfigSourceMissing)
			if completeCoverage && len(versions) == 0 {
				// A malformed compute object also makes the lookup of its disclosures key return empty.
				if compute, held := config.Key(computeDisclosureAckKeyCompute); held {
					_, err := parseHarnessJsonObject(compute, 0, len(compute))
					completeCoverage = err == nil
				}
			}
		} else if self.scope.host.log.V(1).Enabled() {
			self.scope.host.log.Infof("[disclosure]the member's acknowledgments do not read: %s", err)
		}
	}
	marks := self.component.marks
	marks.fileLock.Lock()
	defer marks.fileLock.Unlock()
	if err := self.withCurrent(ctx, snapshot, nil); err != nil {
		return nil, err
	}
	file := self.readMarksWithLock()
	changed, keepIds, added := file.changed(snapshot.disclosures, versions, marks.now().UnixMilli())
	if added {
		if err := self.writeMarksWithLock(ctx, file, keepIds, snapshot, nil); err != nil {
			return nil, err
		}
	}
	list := self.component.registry.listOf(snapshot, locale)
	now := self.component.check.now()
	for i, view := range list.Disclosures {
		disclosure := snapshot.disclosures[i]
		view.Changed = changed[view.Id]
		acknowledged := versions[view.Id]
		// A partial read can confirm the displayed version. Reporting an older or missing version requires a complete read.
		if completeCoverage || view.Version <= acknowledged {
			view.Scope = ComputeDisclosureScopePerson
			view.Acknowledged = acknowledged
			view.Covered, _ = computeDisclosureCovered(acknowledged, disclosure, now)
		}
		view.Covered = !view.Asks || view.Covered
		self.shown[view.Id] = personalDisclosureShown{
			text: disclosure.Text(locale), label: view.Label, asks: view.Asks,
			tuple: ComputeDisclosureShown{Id: view.Id, Version: view.Version, Revision: view.Revision, Locale: view.Locale},
		}
	}
	if err := self.withCurrent(ctx, snapshot, nil); err != nil {
		return nil, err
	}
	return list, nil
}

// Checks both the tuple this review returned and the exact signed text in the latest policy.
func (self *ComputePersonalDisclosureReview) checkShown(shown ComputeDisclosureShown) (*computeDisclosureSnapshot, error) {
	row, held := self.shown[shown.Id]
	if !held || row.tuple != shown {
		return nil, ErrDisclosureChanged
	}
	snapshot, err := self.component.registry.checkShown(shown)
	if err != nil {
		return nil, err
	}
	disclosure, _ := snapshot.disclosure(shown.Id)
	text := disclosure.Text(shown.Locale)
	if disclosure.Label != row.label || disclosure.Asks != row.asks ||
		text.Summary != row.text.Summary || !slices.Equal(text.Exposed, row.text.Exposed) ||
		!slices.Equal(text.Private, row.text.Private) {
		return nil, ErrDisclosureChanged
	}
	return snapshot, nil
}

// Admits the action under the captured app sign-in, enrolled device and the currently checked policy.
func (self *ComputePersonalDisclosureReview) withCurrent(ctx context.Context, snapshot *computeDisclosureSnapshot, use func() error) error {
	return self.WithCurrent(func() error { return self.withPolicy(ctx, snapshot, use) })
}

// Excludes policy changes across a local action. The snapshot was obtained before taking any proof locks.
func (self *ComputePersonalDisclosureReview) withPolicy(ctx context.Context, snapshot *computeDisclosureSnapshot, use func() error) error {
	self.policy.stateLock.Lock()
	defer self.policy.stateLock.Unlock()
	if self.policy.state.newest != snapshot.policy || self.policy.state.highestSeen > snapshot.policy.Version {
		return ErrDisclosureChanged
	}
	if err := ctx.Err(); err != nil || use == nil {
		return err
	}
	return use()
}

// Opens the marks with the keychain selected for the verified enrollment.
func (self *ComputePersonalDisclosureReview) readMarksWithLock() *computeDisclosureMarksFile {
	return self.component.marks.readFromWithLock(func(name string) (io.ReadCloser, error) {
		return self.scope.keychain.openSealed(computeDisclosureMarksClass, computeDisclosureMarksDirectory+"/"+name)
	})
}

// Stages the marks, then admits their durable swap under the same enrolled keychain and app sign-in.
func (self *ComputePersonalDisclosureReview) writeMarksWithLock(ctx context.Context, file *computeDisclosureMarksFile, keepIds []string,
	snapshot *computeDisclosureSnapshot, shown *ComputeDisclosureShown) error {
	data, err := self.component.marks.encodeWithLock(file, keepIds)
	if err != nil {
		return err
	}
	opened := self.scope.keychain
	writer, err := opened.createSealed(computeDisclosureMarksClass, computeDisclosureMarksDirectory+"/"+computeDisclosureMarksName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.seal.finish(); err != nil {
		return err
	}
	testHookBarrier("state.commit.before", opened.hookKey)
	if shown != nil {
		snapshot, err = self.checkShown(*shown)
		if err != nil {
			return err
		}
	}
	err = self.withCurrent(ctx, snapshot, writer.commitFile)
	testHookBarrier("state.commit.after", opened.hookKey)
	return err
}

// Marks the text actually opened by this member. Opening is local to the device.
func (self *ComputePersonalDisclosureReview) OpenShown(ctx context.Context, shown ComputeDisclosureShown, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || self == nil || self.withSignIn == nil {
		return ErrDisclosureAckRefused
	}
	marks := self.component.marks
	marks.fileLock.Lock()
	defer marks.fileLock.Unlock()
	snapshot, err := self.checkShown(shown)
	if err != nil {
		return err
	}
	if err := self.withCurrent(ctx, snapshot, nil); err != nil {
		return err
	}
	keepIds := make([]string, 0, len(snapshot.disclosures))
	for _, disclosure := range snapshot.disclosures {
		keepIds = append(keepIds, disclosure.Id.String())
	}
	file := self.readMarksWithLock()
	file.opened(shown.Id, shown.Version, marks.now().UnixMilli())
	if err := self.writeMarksWithLock(ctx, file, keepIds, snapshot, &shown); err != nil {
		return err
	}
	testHookBarrier("disclosure.personal.open.after", shown.Id)
	return nil
}

// Records the member's confirmed acknowledgment via the vault's path CAS under the original actor and signed config.
func (self *ComputePersonalDisclosureReview) AckShown(ctx context.Context, shown ComputeDisclosureShown, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || self == nil || self.withSignIn == nil {
		return ErrDisclosureAckRefused
	}
	check := func() error {
		snapshot, err := self.checkShown(shown)
		if err != nil {
			return err
		}
		return self.withCurrent(ctx, snapshot, nil)
	}
	if err := check(); err != nil {
		return err
	}
	if self.placeErr != nil {
		return self.placeErr
	}
	place := self.place
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) || !place.authority.ApprovalCapable(place.sidecarId) {
		return ErrDisclosureAckRefused
	}
	identity := self.scope.owner.identity
	pin := self.scope.state.Pin()
	guard := &evsFileWriteGuard{
		sign: func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
			if plan.RepoId != place.vaultId || plan.SignerSidecarId != place.sidecarId ||
				plan.ClientId != identity.ClientId || !proto.Equal(plan.Auth, pin) {
				return nil, ErrDisclosureAckRefused
			}
			return self.sign(ctx, shown, sign)
		},
		beforeSend: func(statement *EvsStatement) error {
			push := statement.Push
			if !bytes.Equal(push.GetRepoId(), place.vaultId.Bytes()) || !bytes.Equal(push.GetSignerSidecarId(), place.sidecarId.Bytes()) ||
				!bytes.Equal(push.GetClientId(), identity.ClientId.Bytes()) || !proto.Equal(push.GetAuth(), pin) {
				return ErrDisclosureAckRefused
			}
			if err := statement.Verify(identity.IdentityPublicKey); err != nil {
				return fmt.Errorf("%w: the vault push has another signer", ErrDisclosureAckRefused)
			}
			return check()
		},
	}
	change := computeDisclosureAckChange(shown.Id, shown.Version)
	testHookBarrier("disclosure.ack.write.before", shown.Id)
	if err := check(); err != nil {
		return err
	}
	_, err := self.store.updateAt(ctx, place, nil, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if err := check(); err != nil {
			return nil, err
		}
		return change(config)
	}, guard)
	if err != nil {
		return err
	}
	testHookBarrier("disclosure.ack.write.after", shown.Id)
	snapshot, err := self.checkShown(shown)
	if err != nil {
		return err
	}
	return self.withCurrent(ctx, snapshot, func() error {
		self.component.acks.Notify()
		return nil
	})
}

// Signs under the same app sign-in and enrollment, checking the config and policy on both sides of the signer.
func (self *ComputePersonalDisclosureReview) sign(ctx context.Context, shown ComputeDisclosureShown,
	sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
	snapshot, err := self.checkShown(shown)
	if err != nil {
		return nil, err
	}
	var signed *bridge.Signed
	err = self.withSignIn(func() error {
		host := self.scope.host
		if !host.enrollLock.TryLock() {
			return ErrMemberTeamScopeRefused
		}
		defer host.enrollLock.Unlock()
		if !self.scope.client.followLock.TryLock() {
			return ErrMemberTeamScopeRefused
		}
		defer self.scope.client.followLock.Unlock()
		check := func() error {
			return self.scope.withCurrentEnrollment(func() error { return self.withPolicy(ctx, snapshot, nil) })
		}
		if err := check(); err != nil {
			return err
		}
		var err error
		signed, err = sign()
		if err != nil {
			return err
		}
		return check()
	})
	if err != nil {
		return nil, err
	}
	return signed, nil
}
