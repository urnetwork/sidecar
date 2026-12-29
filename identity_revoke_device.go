// RevokeDevice (CORE-M3-03, D-CORE-20, I-4, I-15, FI-2, FS-98, FS-124; DESIGN-DETAILS 5.7): §5.6's sign and effects
// rows for a member's revocation of another of its own devices.
//
//	read      the member's vault to its end, for at most 5 s, so that this device judges what the target wrote while
//	          the target stands (identity_revoke_read.go); the removal then goes on whether it was read or not
//	derive    the plan again at the tip it signs at: REVOKE_STALE only if its PlanId changed or it was never previewed
//	          here, REVOKE_PARKS_SELF if P now holds this sidecar; park and void items that entered after the preview,
//	          each resting on a signature in P, join unasked and are listed in the result
//	approve   the call is a person's confirmation, of a ur command on /dev/tty or in an app's UI, which only a
//	          confirmed control call or an app reaches; any other origin, MCP's, a hook's or an unconfirmed control
//	          call's, is refused with nothing signed; where the log covers the act, one presence
//	          check over the act's countersigned bytes (identity_act.go), and a failed or refused check, or evidence
//	          that does not verify, answers REVOKE_CANCELLED with nothing signed
//	sign      the SidecarRevoke, or where the plan needs k > 1 counted signatures its AuthorityProposal with, in the
//	          same act, Suspend{target} signed as its owner, so the target loses scope within 5 s while cosigns are due;
//	          under Presence also a KeyRevoke of each listed key the person left selected, else none. Everything goes
//	          through sidecarAct, so each statement is kept before any is posted and a kill or a lost answer retries
//	          the same bytes until its not_after (identity_pending.go)
//	answer    REVOKE_REFUSED when api or a verifier refuses a statement at the tip; ErrSidecarActPending when the
//	          statements are signed and a post's answer was lost, the decision made and the post going again; anything
//	          before a signature as it is
//	effects   from the revocation's entry, at k > 1 its completing cosign's, which this device sees applied with the
//	          proposal's row gone from PendingProposal: this device commits its Removes first (KEYS-M2-21's commit,
//	          SidecarRevokeEffects.CommitRevocation), then shows the revocation unwitnessed until a HeadCheck peer holds
//	          its position (§6.4's revoker row, TrackRevocation), then, once its follower applied the entry, saves a
//	          head where the network's bridge block needs one, its record signed again where the revocation left its
//	          signer no longer standing (saveBridgeBlockAfter; QD-1205)
//
// That last save is the revocation's own, on the device that made it: ur daemon runs no general config writer, only the
// one for what a person confirmed (ConfigClient.ConfirmedWriter), so no other head would come until the next `ur acl
// push`, and meanwhile a reader holding no block, a new device's, would hold none. A member's removal
// (runMemberRevokeEffects) and a cleanup's revocations (revokeCleanupItem) save alike. Those that cannot leave the
// block's signer standing save nothing: an agent's, which is tagged, and a leaked Delegation's parks, which reach its
// agents alone, sign no block; and a device's own sign-out leaves it no writer, so another Owner's or Admin's next head
// re-signs, whichever head it lands on (WithBridgeBlock).
//
// A target already revoked signs no second SidecarRevoke where the standing one covers the plan; the call then
// revokes its selected keys alone, under Presence, or answers the standing entry.
//
// testHookBarrier brackets the signing point and the effects; each post has identity.post's.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Refuses the ordinary removal of the device that the network's storage still comes from (REVOKE_MOVING): what isn't with
// the hosted store yet is on that device alone. The person goes on without it instead (StorageMoves.GoOnWithout), which ends
// that first. One that is lost or stolen is removed at any time, as a compromise: its designation and its merge entry stay,
// so what it brought opens still where the loss came after that entry. For a loss on or before it, the plan names what no
// device opens any more (DeviceRevokeLoses).
func (self *Sidecar) checkRevokeMoving(sidecarId Id, reason string) error {
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil
	}
	return checkDeviceRevokeMoving(state, sidecarId, reason)
}

// Refuses to revoke the device whose storage is moving to the hosted service, unless it is compromised.
func checkDeviceRevokeMoving(state *ConfigState, sidecarId Id, reason string) error {
	if source, moves := state.HostedStorageSource(); moves && source.SidecarId == sidecarId && reason != DeviceRevokeCompromise {
		return &DeviceRevokeError{Code: DeviceRevokeCodeMoving}
	}
	return nil
}

// A key id RevokeDevice was asked to revoke that the plan does not list.
var ErrSidecarRevokeKey = errors.New("the key is no key item of the plan")

// What a landed revocation hands on beside the tracking the Sidecar's own HeadStopState always gets (trackRevocation).
// KEYS installs the commit (KEYS-M2-21); with none installed the revocation still lands, and any writer leaf commits the
// Removes (§7.10's commit).
type SidecarRevokeEffects interface {
	// Commits this device's Removes of the revoked sidecar's leaves, in the config and directory groups by rotation
	// alone where this device is wrapped, from the revocation's entry.
	CommitRevocation(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) error
	// Told once this device's Removes for the revocation at position have been tried.
	TrackRevocation(position uint64)
}

// What RevokeDevicePlan did.
type DeviceRevocation struct {
	PlanId    Id
	SidecarId Id
	// The SidecarRevoke's entry (n, A_n); for a target a standing revocation covers, that revocation's position
	// alone. Nil while a proposal pends or a post's answer is lost.
	Entry *bridge.AuthPin
	// §7.9's 32-byte proposal_id while k > 1 pends.
	ProposalId []byte
	// The park and void items that entered after the preview and joined unasked.
	Joined []DeviceRevokeItem
	// The keys whose KeyRevoke the act signed.
	RevokedKeyIds [][]byte
	// The statements are signed and kept, and a post's answer was lost: they go again with the same bytes.
	Pending bool
	// On a network that keeps its own storage: our servers refused to sign the device's app out, as they do for a signer
	// that came by an auth key. The log takes the device out all the same.
	StillSignedIn bool
	// This device read the member's vault to its end first, so it judged what the target wrote there. False where the
	// removal did not wait for it.
	VaultRead bool
	// What was kept of the target's notes and settings, nil where nobody asked for it.
	Kept *DeviceRevokeKept
}

// A revocation this device signed whose entry it has not seen yet, watched until it applies: a k > 1 proposal until
// its completing cosign, or a revocation whose post's answer was lost until its retry lands.
type sidecarRevokeWatch struct {
	// the proposal's id; nil for a revocation posted on its own
	proposalId []byte
	sidecarId  Id
	// Local effects keep their existing target-based watch. Cloud cleanup matches the exact confirmed statement.
	localPending bool
	localDone    chan struct{}
	cloud        *deviceCloudRevokeWatch
	cloudReady   bool
	cloudExpiry  func()
	// An exact entry applied before the issuing call knew the post outcome. Only that call owns the receipt.
	cloudLanding *sidecarCloudRevokeLanding
	// A direct post's acknowledged pin, reached only after its synchronous local effects.
	directPin *bridge.AuthPin
}

// The cloud revocation an exact applied entry completed, and that entry's pin, kept for the issuing call.
type sidecarCloudRevokeLanding struct {
	cloud deviceCloudRevoke
	pin   *bridge.AuthPin
}

// The watches a Sidecar holds, in memory, under the revoke plans' lock.
type sidecarRevokeWatches struct {
	watches []*sidecarRevokeWatch
}

// Installs effects as what a landed revocation hands on, replacing any before; the answer removes them, if they are
// still the installed ones.
func (self *Sidecar) InstallRevokeEffects(effects SidecarRevokeEffects) func() {
	var enrollment deviceCloudEnrollment
	if _, ok := effects.(SidecarCloudRevokeEffects); ok {
		enrollment = self.cloudRevokeEnrollment()
	}
	localInstallation := func() uint64 {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		self.revokePlans.effects = effects
		self.revokePlans.localInstallation++
		self.revokePlans.effectsVersion++
		self.revokePlans.cloudEffectEnrollment = enrollment
		if enrollment.identity != nil {
			self.revokePlans.cloudKnownEnrollment = enrollment
		}
		return self.revokePlans.localInstallation
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.revokePlans.stateLock.Lock()
			defer self.revokePlans.stateLock.Unlock()
			if self.revokePlans.localInstallation == localInstallation {
				self.revokePlans.effects = nil
				self.revokePlans.effectsVersion++
				self.revokePlans.cloudEffectEnrollment = deviceCloudEnrollment{}
			}
		})
	}
}

// Ends the turn of a removed device in the move to the hosted store, where nothing it stores is known here: the file of that
// move sets it, nil on a build without it.
var endRemovedStorageTurn func(ctx context.Context, sidecar *Sidecar, sidecarId Id, entry *bridge.AuthPin)

// §5.6's effects row for a revocation of sidecarId that landed at entry: this device's Removes first, then the
// revoker's tracking and the bridge block's head where it needs one, followed by cloud cleanup.
func (self *Sidecar) runRevokeEffects(ctx context.Context, sidecarId Id, entry *bridge.AuthPin) {
	effects := func() SidecarRevokeEffects {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		return self.revokePlans.effects
	}()
	testHookBarrier("identity.revoke.effects.before", sidecarId.String())
	if effects == nil {
		self.log.Infof("[identity]the revocation at %d landed with no committer installed: a writer leaf commits its Removes", entry.GetVersion())
	} else {
		if err := effects.CommitRevocation(ctx, sidecarId, entry); err != nil {
			self.log.Warningf("[identity]this device's Removes for the revocation at %d were not committed: %s", entry.GetVersion(), err)
		}
		effects.TrackRevocation(entry.GetVersion())
	}
	self.trackRevocation(entry.GetVersion())
	self.saveBridgeBlockAfter(ctx, entry)
	self.signalRevokeWord()
	if endRemovedStorageTurn != nil {
		endRemovedStorageTurn(ctx, self, sidecarId, entry)
	}
	testHookBarrier("identity.revoke.effects.after", sidecarId.String())
}

// A revocation's own save (the file's effects row; QD-1205): once this device's follower applied entry, the config
// writer it keeps for confirmed saves saves a head where the network's bridge block needs one, its record signed again
// where the revocation left its signer no longer standing, so a reader holding none, a new device's, takes it from that
// head on, and where its K_sock does, drawn again since who left held it (§9.4; socket_key_rotate.go). Nothing where no
// ConfigClient is installed, no writer runs, this device writes no config head, or neither needs a head.
//
// The revocation stands whatever the save does, so none of this counts against the bound of the request that signed: one
// that ended here would tell the person of a removal that took effect as one that failed. The looks at what the devices
// that are gone moved have ends of their own (sidecar_moved_again.go). The answer then waits for the save
// RevocationAnswerWait at most, and no longer than ctx: with the config repo's store out of reach the save goes on until
// the Sidecar ends or its tries are used up, each of its waits bounded by the writer's PublishTimeout. A failure is logged
// and answers nothing. The log then still says what is owed, so the next head of a device that may do either does it,
// whichever head that lands on; and a removed device is refused by the log alone, with its old K_sock or without it.
func (self *Sidecar) saveBridgeBlockAfter(ctx context.Context, entry *bridge.AuthPin) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || entry == nil {
		return
	}
	defer pauseRequest(ctx)()
	client := authority.client
	// first, since the save's base would pass what the devices that are gone signed (sidecar_moved_again.go)
	self.signMovedAgainAfter(ctx, client, entry)
	writer := client.ConfirmedWriter()
	if writer == nil {
		return
	}
	late := self.clock.After(writer.settings.RevocationAnswerWait)
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		self.saveRevocationHead(self.ctx, client, writer, entry)
	}()
	select {
	case <-saved:
	case <-ctx.Done():
	case <-late:
		self.log.Infof("[identity]the revocation at %d answers before the head for the bridge block and K_sock is saved", entry.GetVersion())
	}
}

// saveBridgeBlockAfter's save, on ctx, the Sidecar's own.
func (self *Sidecar) saveRevocationHead(ctx context.Context, client *ConfigClient, writer *ConfigWriter, entry *bridge.AuthPin) {
	state, err := func() (*ConfigState, error) {
		waitCtx, cancel := context.WithTimeout(ctx, writer.settings.PublishTimeout)
		defer cancel()
		return client.WaitFor(waitCtx, entry.GetVersion())
	}()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		self.log.Warningf("[identity]the bridge block and K_sock were not looked at after the revocation at %d: %s", entry.GetVersion(), err)
		return
	}
	if !state.IsConfigWriter(writer.args.SidecarId) {
		return
	}
	pin, err := writer.SaveBridgeBlock(ctx)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		self.log.Warningf("[identity]the head for the bridge block and K_sock after the revocation at %d was not saved: %s", entry.GetVersion(), err)
	case pin != nil:
		self.log.Infof("[identity]the bridge block and K_sock stand in the base at %d after the revocation at %d", pin.GetVersion(), entry.GetVersion())
	}
}

// The watcher's step for one applied entry: a SidecarRevoke of a watched target that took effect, its proposal's row
// gone, runs the effects at this entry, the completing cosign's or the retried post's.
func (self *Sidecar) applyRevokeEntry(authority SidecarAuthority, entry *SidecarAuthorityEntry) {
	if entry == nil || entry.Pin == nil {
		return
	}
	self.noteRevokeEntry(entry)
	proposals, _ := authority.(SidecarAuthorityProposals)
	currentAuthority, authorityVersion := self.revokeAuthority()
	type appliedRevoke struct {
		sidecarId Id
		local     bool
		localDone chan struct{}
		cloud     deviceCloudRevoke
	}
	completed := []appliedRevoke{}
	var stopExpiries []func()
	func() {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		if len(self.revokeWatches.watches) == 0 {
			return
		}
		if entry.Applied && authority == currentAuthority {
			self.revokeWatches.watches = slices.DeleteFunc(self.revokeWatches.watches, func(watch *sidecarRevokeWatch) bool {
				if cloud := watch.cloud; cloud != nil {
					scope := cloud.cloud.scope
					detached := scope.authorityVersion < authorityVersion || scope.effectsVersion != self.revokePlans.effectsVersion
					expired := scope.authorityVersion == authorityVersion && cloud.authority == authority && cloud.notAfterMs < entry.TimeMs
					if detached || expired {
						stopExpiries = append(stopExpiries, watch.retireCloudWithLock())
					}
				}
				return !watch.localPending && watch.cloud == nil
			})
		}
		for _, effect := range entry.Effects {
			if effect.Type != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
				continue
			}
			revoke := &bridge.SidecarRevoke{}
			if err := proto.Unmarshal(effect.Body, revoke); err != nil {
				continue
			}
			self.revokeWatches.watches = slices.DeleteFunc(self.revokeWatches.watches, func(watch *sidecarRevokeWatch) bool {
				if !bytes.Equal(revoke.GetSidecarId(), watch.sidecarId.Bytes()) {
					return false
				}
				if watch.proposalId != nil && proposals != nil && proposals.PendingProposal(watch.proposalId) != nil {
					// another revocation of the target landed; this proposal still pends
					return false
				}
				ready := appliedRevoke{sidecarId: watch.sidecarId, local: watch.localPending}
				if watch.localPending && watch.cloud != nil {
					watch.localDone = make(chan struct{})
				}
				watch.localPending = false
				ready.localDone = watch.localDone
				cloud := watch.cloud.applied(authority, entry, effect)
				if cloud.scope.enrollment.identity != nil {
					switch {
					case watch.directPin != nil && !proto.Equal(watch.directPin, entry.Pin):
						stopExpiries = append(stopExpiries, watch.retireCloudWithLock())
					case watch.cloudReady:
						ready.cloud = cloud
						stopExpiries = append(stopExpiries, watch.retireCloudWithLock())
					default:
						watch.cloudLanding = &sidecarCloudRevokeLanding{cloud: cloud, pin: proto.Clone(entry.Pin).(*bridge.AuthPin)}
						stopExpiries = append(stopExpiries, watch.retireCloudWithLock())
					}
				}
				if ready.local || ready.cloud.scope.enrollment.identity != nil {
					completed = append(completed, ready)
				}
				return watch.cloud == nil
			})
		}
	}()
	for _, stop := range stopExpiries {
		if stop != nil {
			stop()
		}
	}
	for _, revoke := range completed {
		// the follower's goroutine must not block on a commit, which ends with the Sidecar's context
		pin := proto.Clone(entry.Pin).(*bridge.AuthPin)
		go func() {
			if revoke.local {
				self.runRevokeEffects(self.ctx, revoke.sidecarId, proto.Clone(pin).(*bridge.AuthPin))
				if revoke.localDone != nil {
					close(revoke.localDone)
				}
			} else if revoke.localDone != nil {
				select {
				case <-revoke.localDone:
				case <-self.ctx.Done():
					return
				}
			}
			self.runCloudRevoke(self.ctx, revoke.cloud, pin)
		}()
	}
}

// Holds the watch until its entry applies. A cloud part also ends at its statement's not-after time or when the
// Sidecar closes: before the local apply only the cloud part retires, after it the whole watch goes.
func (self *Sidecar) addRevokeWatch(watch *sidecarRevokeWatch) {
	cloud := watch.cloud
	func() {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		self.revokeWatches.watches = append(self.revokeWatches.watches, watch)
	}()
	if cloud == nil {
		return
	}
	expire := func() {
		stop := func() func() {
			self.revokePlans.stateLock.Lock()
			defer self.revokePlans.stateLock.Unlock()
			if watch.localPending {
				return watch.retireCloudWithLock()
			}
			return self.dropRevokeWatchWithLock(watch)
		}()
		if stop != nil {
			stop()
		}
	}
	stopClock := self.clock.AfterFunc(time.UnixMilli(cloud.notAfterMs).Sub(self.statementTime()), expire)
	stopClose := context.AfterFunc(self.ctx, expire)
	stop := func() {
		stopClock()
		stopClose()
	}
	kept := func() bool {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		if watch.cloud != cloud {
			return false
		}
		watch.cloudExpiry = stop
		return true
	}()
	if !kept {
		stop()
	}
}

// Removes the watch and stops its cloud expiry.
func (self *Sidecar) dropRevokeWatch(watch *sidecarRevokeWatch) {
	stop := func() func() {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		return self.dropRevokeWatchWithLock(watch)
	}()
	if stop != nil {
		stop()
	}
}

// Removes the watch under the revoke plans' lock, which the caller holds, and returns its cloud expiry's stop to
// call after the lock is released (nil for none).
func (self *Sidecar) dropRevokeWatchWithLock(watch *sidecarRevokeWatch) func() {
	self.revokeWatches.watches = slices.DeleteFunc(self.revokeWatches.watches, func(each *sidecarRevokeWatch) bool { return each == watch })
	return watch.retireCloudWithLock()
}

// Ends the watch's cloud part under the revoke plans' lock and returns its expiry's stop to call after the lock is
// released (nil for none).
func (self *sidecarRevokeWatch) retireCloudWithLock() func() {
	stop := self.cloudExpiry
	self.cloud, self.cloudExpiry = nil, nil
	return stop
}

// Releases a direct cloud watch only after its local effects. The apply can precede or follow the post's answer.
func (self *Sidecar) finishDirectCloudRevoke(ctx context.Context, watch *sidecarRevokeWatch, pin *bridge.AuthPin) {
	if watch == nil {
		return
	}
	cloud := func() deviceCloudRevoke {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		if landed := watch.cloudLanding; landed != nil {
			watch.cloudLanding = nil
			if proto.Equal(pin, landed.pin) {
				return landed.cloud
			}
		} else if watch.cloud != nil {
			watch.directPin, watch.cloudReady = proto.Clone(pin).(*bridge.AuthPin), true
		}
		return deviceCloudRevoke{}
	}()
	self.runCloudRevoke(ctx, cloud, pin)
}

// A lost reply or proposal normally waits for the follower. If its exact entry passed while the post was in
// flight, it owns the local and cloud effects already.
func (self *Sidecar) finishPendingRevokeWatch(watch *sidecarRevokeWatch) {
	landed := func() *sidecarCloudRevokeLanding {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		if landed := watch.cloudLanding; landed != nil {
			watch.cloudLanding = nil
			return landed
		}
		watch.localPending, watch.cloudReady = true, true
		if !slices.Contains(self.revokeWatches.watches, watch) {
			self.revokeWatches.watches = append(self.revokeWatches.watches, watch)
		}
		return nil
	}()
	if landed != nil {
		go func() {
			self.runRevokeEffects(self.ctx, watch.sidecarId, proto.Clone(landed.pin).(*bridge.AuthPin))
			self.runCloudRevoke(self.ctx, landed.cloud, landed.pin)
		}()
	}
}

// §5.4's RevokeDevice: signs the plan planId names, which PreviewDeviceRevoke answered on this Sidecar, re-derived at
// the tip. revokeKeyIds are the plan's key items the person left selected. presence is the host's check over the
// act's countersigned bytes, returning §6.9's WebAuthnEvidence encoded, nil only while the plan's Presence is unset.
// Answers the SidecarRevoke's entry, or at k > 1 the proposal's 32-byte id while it pends. Every refusal is a
// *DeviceRevokeError with §5.6's code; ErrSidecarActPending means the statements are signed and their post goes
// again. The caller is a person's confirmation: a ur command confirmed on /dev/tty, an app's UI or a remote-mode
// app's confirmed control calls, never MCP.
func (self *Sidecar) RevokeDevice(ctx context.Context, planId Id, revokeKeyIds [][]byte, presence func(challenge []byte) ([]byte, error)) (*bridge.AuthPin, []byte, error) {
	var check SidecarPresenceCheck
	if presence != nil {
		check = func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
			encoded, err := presence(countersignedBytes)
			if err != nil {
				return nil, err
			}
			evidence := &bridge.WebAuthnEvidence{}
			if err := proto.Unmarshal(encoded, evidence); err != nil {
				return nil, err
			}
			return evidence, nil
		}
	}
	revocation, err := self.RevokeDevicePlan(ctx, planId, revokeKeyIds, SidecarActConfirmed, check)
	if revocation == nil {
		return nil, nil, err
	}
	return revocation.Entry, revocation.ProposalId, err
}

// RevokeDevice with its whole result: the items that joined since the preview and the keys revoked beside the entry
// and the proposal. origin says who asked: anything but a person's confirmation, MCP's, a hook's or an unconfirmed
// control call's, is ErrSidecarActMode with nothing signed (D-CORE-13). check is the presence check as an act takes
// it. On REVOKE_REFUSED and ErrSidecarActPending the result says what landed before. A plan that loses files is
// REVOKE_LOSES_FILES here: it's RevokeDeviceChosen that takes the person's word for that.
func (self *Sidecar) RevokeDevicePlan(ctx context.Context, planId Id, revokeKeyIds [][]byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	return self.revokeDevicePlan(ctx, planId, &DeviceRevokeChoice{RevokeKeyIds: revokeKeyIds}, origin, check)
}

// RevokeDevicePlan as the person chose it. An alarm's plan (PreviewApprovalRevoke) decides its alarm once it is signed.
func (self *Sidecar) RevokeDeviceChosen(ctx context.Context, planId Id, choice *DeviceRevokeChoice, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	var alarm *sidecarApprovalRecord
	if preview := self.revokePreview(planId); preview != nil && preview.approvalId != nil {
		alarm = self.recordedApproval(*preview.approvalId)
	}
	revoke := self.revokeDevicePlan
	if choice.Keep {
		revoke = self.revokeDeviceKeeping
	}
	revocation, err := revoke(ctx, planId, choice, origin, check)
	if alarm != nil && (err == nil || errors.Is(err, ErrSidecarActPending)) {
		if closeErr := self.closeApprovalItem(alarm, SidecarDecisionRevoke, err != nil); closeErr != nil {
			self.log.Warningf("[identity]the alarm %s stays open after its device's removal: %s", alarm.ItemId, closeErr)
		}
	}
	return revocation, err
}

// Signs the plan of planId as choice says.
func (self *Sidecar) revokeDevicePlan(ctx context.Context, planId Id, choice *DeviceRevokeChoice, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	identity, authority, cloudScope, err := self.deviceRevokeState()
	if err != nil {
		return nil, err
	}
	preview := self.revokePreview(planId)
	if preview == nil {
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeStale}
	}
	if err := self.checkRevokeMoving(preview.plan.SidecarId, preview.plan.Reason); err != nil {
		return nil, err
	}
	vaultRead := self.readVaultBeforeRevoke(ctx)
	derivation, err := self.deriveDeviceRevoke(authority, identity, preview.plan.SidecarId, preview.plan.Reason, time.Time{}, preview.plan.SinceN, true)
	if err != nil {
		return nil, err
	}
	plan := derivation.plan
	if plan.PlanId != planId {
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeStale}
	}
	if err := plan.Loses.accepted(choice.Loses); err != nil {
		return nil, err
	}
	revokeKeyIds := choice.RevokeKeyIds
	revocation := &DeviceRevocation{PlanId: planId, SidecarId: plan.SidecarId, VaultRead: vaultRead}
	// park and void items that entered after the preview join unasked
	for _, item := range plan.Items {
		if item.Effect != DeviceRevokeEffectPark && item.Effect != DeviceRevokeEffectVoid {
			continue
		}
		previewed := slices.ContainsFunc(preview.plan.Items, func(seen DeviceRevokeItem) bool {
			return seen.Effect == item.Effect && seen.Kind == item.Kind && bytes.Equal(seen.Id, item.Id) && seen.Position == item.Position
		})
		if !previewed {
			revocation.Joined = append(revocation.Joined, item)
		}
	}
	planKeyIds := derivation.keyIds()
	for _, keyId := range revokeKeyIds {
		if !slices.ContainsFunc(planKeyIds, func(planKeyId []byte) bool { return bytes.Equal(planKeyId, keyId) }) {
			return nil, fmt.Errorf("%w: %s", ErrSidecarRevokeKey, hex.EncodeToString(keyId))
		}
	}
	if plan.Presence && check == nil {
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeCancelled}
	}

	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	var cloud deviceCloudRevoke
	if cloudScope.matches(preview.cloudScope) && self.cloudRevokeOwnsAct(cloudScope, act, authority) && derivation.targetMemberId == preview.targetMemberId {
		cloud = deviceCloudRevoke{
			scope: cloudScope, targetId: plan.SidecarId, memberId: derivation.targetMemberId, revokedAt: derivation.revokedAt,
		}
	}
	proposal := false
	var cloudRevokeBody []byte
	suspend := func() error {
		suspendId := make([]byte, len(Id{}))
		if _, err := io.ReadFull(rand.Reader, suspendId); err != nil {
			return fmt.Errorf("no randomness for a suspend id: %w", err)
		}
		return act.Add(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: plan.SidecarId.Bytes(), SuspendId: suspendId})
	}
	// the revocation's or the proposal's place in the act
	revokeAt := 0
	if derivation.signsRevoke {
		revoke := &bridge.SidecarRevoke{SidecarId: plan.SidecarId.Bytes(), Reason: derivation.reason, SinceN: plan.SinceN}
		if derivation.holdsFirst {
			// its entry is where the revocation starts, so that it covers nothing from before
			if err := suspend(); err != nil {
				return nil, err
			}
			revokeAt = len(act.statements)
		}
		if 1 < plan.Signatures {
			proposal = true
			proposedBytes, err := act.proposedStatementBytes(revoke)
			if err != nil {
				return nil, err
			}
			cloudRevokeBody = proposedBytes
			if err := act.Add(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
				StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE),
				Statement:     proposedBytes,
			}); err != nil {
				return nil, err
			}
			if !derivation.holdsFirst {
				// the target loses scope at once, while cosigns are due
				if err := suspend(); err != nil {
					return nil, err
				}
			}
		} else {
			if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); err != nil {
				return nil, err
			}
			cloudRevokeBody = act.statements[revokeAt].body
		}
	}
	// a KeyRevoke of each selected key only with presence evidence, else none
	if plan.Presence {
		for _, keyId := range revokeKeyIds {
			if err := act.Add(bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{KeyId: bytes.Clone(keyId)}); err != nil {
				return nil, err
			}
			revocation.RevokedKeyIds = append(revocation.RevokedKeyIds, bytes.Clone(keyId))
		}
	}
	if len(act.statements) == 0 {
		// the standing revocation covers the plan and no key is to be revoked: nothing to sign
		revocation.Entry = &bridge.AuthPin{Version: derivation.revokedAt}
		self.dropRevokePreview(planId)
		self.retryCloudRevoke(ctx, cloud, plan.Presence)
		return revocation, nil
	}
	if plan.Loses != nil && self.asksInBrowser() {
		// a page's word is no proof that the person was shown what is lost: they confirm the sheet that says it, or nothing
		act.keyed = true
		if !self.saysFilesLost(act.statements) {
			return nil, &DeviceRevokeError{Code: DeviceRevokeCodeCancelled}
		}
	}
	// the act's own reading of the log decides the check, whatever the plan said
	if _, covered, err := act.CountersignedBytes(); err != nil {
		return nil, err
	} else if covered && check == nil {
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeCancelled}
	}
	if proposal {
		revocation.ProposalId = act.proposalId(revokeAt)
	}
	var watch *sidecarRevokeWatch
	var keepWatch bool
	if derivation.signsRevoke && cloud.scope.enrollment.identity != nil {
		// Capture an exact applied entry even when it overtakes the post's answer.
		watch = &sidecarRevokeWatch{
			proposalId: revocation.ProposalId, sidecarId: plan.SidecarId,
			cloud: &deviceCloudRevokeWatch{cloud: cloud, authority: authority, revoke: cloudRevokeBody, notAfterMs: act.statements[revokeAt].notAfterMs},
		}
		self.addRevokeWatch(watch)
		defer func() {
			if !keepWatch {
				self.dropRevokeWatch(watch)
			}
		}()
	}

	if derivation.signsRevoke {
		self.keepRevokeAnswer(preview, choice.Keep, &deviceRevokeAnswer{
			After: derivation.at.GetVersion(), UntilMillis: act.statements[revokeAt].notAfterMs, StatementId: act.statementId(revokeAt), Word: vaultRead,
		})
	}
	testHookBarrier("identity.revoke.sign.before", plan.SidecarId.String())
	pins, runErr := act.Run(ctx, check)
	revocation.StillSignedIn = act.stillSignedIn
	testHookBarrier("identity.revoke.sign.after", plan.SidecarId.String())
	// the entry of the revocation or of its proposal
	pins = pins[min(revokeAt, len(pins)):]
	if derivation.signsRevoke && runErr != nil && !errors.Is(runErr, ErrSidecarActPending) && (len(pins) == 0 || pins[0] == nil) {
		self.dropRevokeAnswer(plan.SidecarId)
	}
	switch {
	case errors.Is(runErr, ErrSidecarActPresence):
		// nothing was signed
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeCancelled}
	case errors.Is(runErr, ErrSidecarActRefused):
		runErr = fmt.Errorf("%w: %w", &DeviceRevokeError{Code: DeviceRevokeCodeRefused}, runErr)
	case errors.Is(runErr, ErrSidecarActPending):
		revocation.Pending = true
	case runErr != nil:
		return nil, runErr
	}
	// signed: the plan is spent, whatever its posts' answers
	self.dropRevokePreview(planId)
	if derivation.signsRevoke {
		landed := 0 < len(pins) && pins[0] != nil
		switch {
		case !proposal && landed:
			revocation.Entry = pins[0]
			pin := proto.Clone(pins[0]).(*bridge.AuthPin)
			self.runRevokeEffects(ctx, plan.SidecarId, pins[0])
			self.finishDirectCloudRevoke(ctx, watch, pin)
			keepWatch = true
		case proposal && (landed || revocation.Pending), !proposal && revocation.Pending:
			// the effects wait for the entry this device sees applied: the completing cosign's, or the retried post's
			if watch == nil {
				self.addRevokeWatch(&sidecarRevokeWatch{proposalId: revocation.ProposalId, sidecarId: plan.SidecarId, localPending: true})
			} else {
				self.finishPendingRevokeWatch(watch)
				keepWatch = true
			}
		}
	} else if derivation.revokedAt != 0 {
		revocation.Entry = &bridge.AuthPin{Version: derivation.revokedAt}
		if runErr == nil {
			self.runCloudRevoke(ctx, cloud, nil)
		}
	}
	return revocation, runErr
}

// The plan an alarm's revoke answer signs, for a UI to show before the person decides (§5.6's revocation: §18.5's
// alarm answers that revoke a named device run as PreviewDeviceRevoke and RevokeDevice with the since_n the alarm
// fixes): a compromise revocation of the item's device from the entry that opened the item. Signing it decides the item.
func (self *Sidecar) PreviewApprovalRevoke(ctx context.Context, approvalId Id) (*DeviceRevokePlan, error) {
	identity, authority, cloudScope, err := self.deviceRevokeState()
	if err != nil {
		return nil, err
	}
	item, err := func() (*sidecarApprovalRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return nil, err
		}
		for _, item := range record.Items {
			if item.ItemId == approvalId && !item.Decided {
				copied := *item
				return &copied, nil
			}
		}
		return nil, ErrSidecarApprovalUnknown
	}()
	if err != nil {
		return nil, err
	}
	derivation, err := self.deriveApprovalRevoke(authority, identity, item)
	if err != nil {
		return nil, err
	}
	derivation.cloudScope, derivation.approvalId = cloudScope, &approvalId
	self.keepRevokePreview(derivation)
	plan := self.previewCloudRevoke(ctx, derivation)
	plan.Items = append(plan.Items, self.previewInboxKeys(ctx, plan)...)
	plan.SignOut = self.planSignOut(ctx, derivation)
	return plan, nil
}

// The plan of an alarm item's revoke answer: compromise, from the position the alarm fixed, whatever that loses
// (identity_revoke_loses.go).
func (self *Sidecar) deriveApprovalRevoke(authority SidecarAuthority, identity *SidecarIdentity, item *sidecarApprovalRecord) (*deviceRevokeDerivation, error) {
	if item.SidecarId == nil || item.Position == 0 {
		return nil, ErrSidecarApprovalUnknown
	}
	return self.deriveDeviceRevoke(authority, identity, *item.SidecarId, DeviceRevokeCompromise, time.Time{}, item.Position, true)
}

// An alarm item's revoke answer: the compromise revocation of its device from the alarm's position, through
// RevokeDevicePlan. No key is revoked from here; `ur devices revoke` offers them. One that loses files is REVOKE_LOSES_FILES
// and signs nothing: the person sees PreviewApprovalRevoke's plan first, which RevokeDeviceChosen signs and which decides
// the alarm.
func (self *Sidecar) decideApprovalRevoke(ctx context.Context, authority SidecarAuthority, item *sidecarApprovalRecord, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	identity, currentAuthority, cloudScope, err := self.deviceRevokeState()
	if err != nil {
		return err
	}
	derivation, err := self.deriveApprovalRevoke(authority, identity, item)
	if err != nil {
		return err
	}
	if currentAuthority == authority {
		derivation.cloudScope = cloudScope
	}
	self.keepRevokePreview(derivation)
	_, err = self.RevokeDevicePlan(ctx, derivation.plan.PlanId, nil, origin, check)
	return err
}
