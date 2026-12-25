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
//	pace     api's: a 429 says how long to wait, and any other refusal waits BounceRefusedInterval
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

// What bindFromSidecar binds as MailBinding.PublishBurned: signs that the labels are burned and posts it to api.
func mailBurnedPublisher(api *SidecarApi, networkId Id, sidecarId Id, sign func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)) func(ctx context.Context, labels []string) ([]string, error) {
	return func(ctx context.Context, labels []string) ([]string, error) {
		statement, err := SignMailBurned(networkId, sidecarId, labels, sign)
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
		answer, err := binding.PublishBurned(ctx, statement)
		testHookBarrier("mail.burner.bounce.after", "")
		if err != nil {
			self.waitBurned(now, err, settings)
			return published, err
		}
		for _, label := range answer {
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
			for _, label := range answer {
				self.burnedKnownTimes[label] = now
			}
		}()
		published += len(answer)
		if len(answer) < len(statement) {
			break
		}
	}
	return published, nil
}

// Holds the next publish back as api asked, or for BounceRefusedInterval after a refusal that says nothing: this device
// may not, or an api older than the route. A call that got no answer is made again at the next pass.
func (self *MailClient) waitBurned(now time.Time, err error, settings *MailBurnerSettings) {
	var refusal *SidecarApiError
	if !errors.As(err, &refusal) {
		return
	}
	wait := time.Duration(refusal.RetryAfterMs) * time.Millisecond
	if wait == 0 && http.StatusBadRequest <= refusal.Status && refusal.Status < http.StatusInternalServerError {
		wait = settings.BounceRefusedInterval
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.burnedWaitTime = now.Add(wait)
}
