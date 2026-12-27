//go:build !sidecar_http && !ios_extension

// Mail to a deleted Burner address bounces at once, with every device off (§15.9's Burn; DESIGN-THIRD-PASS.md entry 5,
// part G): once a label burns, a device of its member's asks api for a null MX at it (mail_burned.go).
//
//	when     at each act that burns: Burn, which "Done with this login" and a category's deletion call too, and a
//	         rotation stopped now, right after the burn; a rotated address's 30 days ending, in the pass that burns it.
//	         Never a pause, which can be taken back, and never an inbox address, which DNS can't tell from the others
//	         at its name
//	retry    PublishBurnedLabels, each component pass: this member's burned labels that DNS isn't known to refuse at, so
//	         a burn made offline, or by a device that went away, is published by whichever of the member's devices
//	         passes next. The burn stands before it is asked, waits for it BounceTimeout at most and never fails with
//	         it: receivers answer 550 5.1.1 from the burn on
//	known    from the zone the pass read, where it shows this device the label, and from api's own answers for
//	         MailBurnerSettings.BounceKnownInterval, after which they are asked again, so records a server lost come back
//	check    TakeBackUnburnedLabels, each component pass: api can't read whose address a label is, so another device of the
//	         network could have DNS refuse one that nobody burned. What is burned stands in mailcfg alone, whose record
//	         only a device of the member whose address it is may write. So a label the zone refuses mail at while that
//	         record says otherwise is taken back, by a device of that member's or an Owner's, for every member. The
//	         zone shows burned labels to each device that may burn. The record is read again first, and a burn writes it
//	         before it asks DNS, so no burn of another device's is mistaken for one that never was
//	pace     api's: a 429 says how long to wait, and any other refusal waits BounceRefusedInterval. A label whose burn by
//	         this device was taken back counts as known: api won't refuse it for this device again
//	remote   on a Community device whose mail its receiver holds, the receiver burns and publishes (mail_remote.go)
//
// Nothing here logs a label (I-13). Off the page Worker's leg, which burns nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The null MX's one value (RFC 7505 §3).
const mailNullMx = "0 ."

// What bindFromSidecar binds as MailBinding.PublishBurned: signs that the labels are burned, or aren't, and posts it to
// api.
func mailBurnedPublisher(api *SidecarApi, networkId Id, sidecarId Id, sign func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)) func(ctx context.Context, labels []string, takenBack bool) (*MailBurnedResult, error) {
	return func(ctx context.Context, labels []string, takenBack bool) (*MailBurnedResult, error) {
		statement, err := SignMailBurned(networkId, sidecarId, labels, takenBack, sign)
		if err != nil {
			return nil, err
		}
		return api.MailBurned(ctx, statement)
	}
}

// The labels directly under zone's apex that it publishes a null MX at.
func mailBouncingLabels(zone *DnsZone) []string {
	labels := []string{}
	apex := strings.TrimSuffix(dnsAsciiLower(zone.Apex()), ".")
	if apex == "" {
		return labels
	}
	for _, recordSet := range zone.RecordSets {
		if recordSet.Type != "MX" || !slices.Equal(recordSet.Values, []string{mailNullMx}) {
			continue
		}
		label, ok := strings.CutSuffix(strings.TrimSuffix(dnsAsciiLower(recordSet.Name), "."), "."+apex)
		if ok && IsWordNumberDnsLabel(label) {
			labels = append(labels, label)
		}
	}
	return labels
}

// Asks DNS to refuse mail at the label that just burned, for at most BounceTimeout. What fails here is the next pass's.
func (self *MailClient) bounceBurned(ctx context.Context, label string) {
	binding, _, err := self.bound()
	if err != nil || binding.PublishBurned == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, self.burnerSettings().BounceTimeout)
	defer cancel()
	if _, err := self.publishBurned(ctx, binding, []string{label}); err != nil {
		self.log.Warningf("[mail]a burned label is not refused in dns yet: %v", err)
	}
}

// Publishes each of this member's burned labels that DNS isn't known to refuse mail at (the file header's retry row):
// how many it now does. Nothing to do while the binding publishes none or the receiver of a Community network does it.
func (self *MailClient) PublishBurnedLabels(ctx context.Context) (int, error) {
	binding, _, err := self.bound()
	if err != nil || binding.PublishBurned == nil {
		return 0, nil
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		return 0, err
	}
	burners, err := self.Burners(ctx)
	if errors.Is(err, ErrMailNoMailbox) || errors.Is(err, ErrMailNoConfig) || errors.Is(err, ErrMailConfigNotSynced) {
		// nothing of this member's to publish yet
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	labels := []string{}
	for _, burner := range burners {
		if burner.State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
			labels = append(labels, burner.Label)
		}
	}
	return self.publishBurned(ctx, binding, labels)
}

// Whether the device is an Owner's own.
func mailOwnersDevice(state *AclState, sidecarId Id) bool {
	device := state.sidecarState(sidecarId)
	return device != nil && device.valid && !device.tagged && device.autogroups&aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER) != 0
}

// Those of bouncing, sorted, whose burner isn't burned: the mailbox's own, or with every each member's.
func mailUnburnedLabels(burners []*MailBurnerInfo, bouncing []string, mailboxId Id, every bool) []string {
	refused := map[string]bool{}
	for _, label := range bouncing {
		refused[label] = true
	}
	labels := []string{}
	for _, burner := range burners {
		if refused[burner.Label] && burner.State != protocol.MailBurnerState_MAIL_BURNER_BURNED && (every || burner.MailboxRepoId == mailboxId) {
			labels = append(labels, burner.Label)
		}
	}
	slices.Sort(labels)
	return labels
}

// Has DNS take mail again at each label it refuses though mailcfg says that it isn't burned (the file header's check
// row): how many it now does. This member's labels, and on an Owner's device every member's. A label no mailcfg record
// holds is left as it is, since nobody's mail goes there.
func (self *MailClient) TakeBackUnburnedLabels(ctx context.Context) (int, error) {
	binding, _, state, err := self.state()
	if err != nil || binding.PublishBurned == nil || len(binding.BouncingLabels) == 0 {
		return 0, nil
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		return 0, err
	}
	now := self.clock.Now()
	waiting := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return now.Before(self.takeBackWaitTime)
	}()
	if waiting {
		return 0, nil
	}
	mailboxId, err := self.mailboxId()
	if errors.Is(err, ErrMailNoMailbox) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	config, err := self.syncedConfig(ctx)
	if errors.Is(err, ErrMailNoConfig) || errors.Is(err, ErrMailConfigNotSynced) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	burners, err := config.Burners()
	if err != nil {
		return 0, err
	}
	labels := []string{}
	for _, label := range mailUnburnedLabels(burners, binding.BouncingLabels, mailboxId, mailOwnersDevice(state, self.sidecarId)) {
		current, err := config.Burner(ctx, label)
		if errors.Is(err, ErrMailConfigAddressAbsent) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if current.State != protocol.MailBurnerState_MAIL_BURNER_BURNED {
			labels = append(labels, label)
		}
	}
	takenBack := 0
	for statement := range slices.Chunk(labels, MailBurnedLabelsMaxCount) {
		testHookBarrier("mail.burner.take_back.before", "")
		answer, err := binding.PublishBurned(ctx, statement, true)
		testHookBarrier("mail.burner.take_back.after", "")
		if err != nil {
			wait := mailBurnedWait(err, self.burnerSettings())
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.takeBackWaitTime = now.Add(wait)
			return takenBack, err
		}
		if !slices.Equal(answer.TakenBack, statement) {
			return takenBack, fmt.Errorf("mail burner: %w", ErrSidecarApiReply)
		}
		takenBack += len(statement)
	}
	return takenBack, nil
}

// Publishes the labels DNS isn't known to refuse mail at, a statement's worth at a time, and stops at the first refusal
// or at the first answer that leaves one out, which is api's pace: the next pass goes on from there.
func (self *MailClient) publishBurned(ctx context.Context, binding *MailBinding, labels []string) (int, error) {
	settings := self.burnerSettings()
	now := self.clock.Now()
	pending := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if now.Before(self.burnedWaitTime) {
			return nil
		}
		return slices.DeleteFunc(slices.Clone(labels), func(label string) bool {
			knownTime, known := self.burnedKnownTimes[label]
			return known && now.Before(knownTime.Add(settings.BounceKnownInterval)) || slices.Contains(binding.BouncingLabels, label)
		})
	}()
	slices.Sort(pending)
	published := 0
	for statement := range slices.Chunk(slices.Compact(pending), MailBurnedLabelsMaxCount) {
		testHookBarrier("mail.burner.bounce.before", "")
		answer, err := binding.PublishBurned(ctx, statement, false)
		testHookBarrier("mail.burner.bounce.after", "")
		if err != nil {
			wait := mailBurnedWait(err, settings)
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.burnedWaitTime = now.Add(wait)
			return published, err
		}
		answered := slices.Concat(answer.Published, answer.TakenBack)
		for _, label := range answered {
			if !slices.Contains(statement, label) {
				return published, fmt.Errorf("mail burner: %w", ErrSidecarApiReply)
			}
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.burnedKnownTimes == nil {
				self.burnedKnownTimes = map[string]time.Time{}
			}
			for _, label := range answered {
				self.burnedKnownTimes[label] = now
			}
		}()
		published += len(answer.Published)
		if len(answered) < len(statement) {
			break
		}
	}
	return published, nil
}

// How long api asked to wait, or BounceRefusedInterval after a refusal that says nothing: this device may not, or an api
// older than the route. Zero for a call that got no answer, which is made again at the next pass.
func mailBurnedWait(err error, settings *MailBurnerSettings) time.Duration {
	var refusal *SidecarApiError
	if !errors.As(err, &refusal) {
		return 0
	}
	if wait := time.Duration(refusal.RetryAfterMs) * time.Millisecond; 0 < wait {
		return wait
	}
	if http.StatusBadRequest <= refusal.Status && refusal.Status < http.StatusInternalServerError {
		return settings.BounceRefusedInterval
	}
	return 0
}
