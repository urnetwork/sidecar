//go:build !sidecar_http && !ios_extension

// §15.9's Rotation on a device (owner decisions 911 and 912; DESIGN-UI.md's B6, B13 and B14, UI-6, Q-UI-33; AN-10):
// a category's address gets a new label, keeping the name before the @, and the old one keeps receiving into the
// category's inbox for MailBurnerSettings.RotationKeep, 30 days, or stops at once, and then burns, its mail kept
// either way. mailcfg's half is mail_config_rotate.go.
//
//	rotate   RotateBurner is an outward action as CreateBurner is: the same local limits first, then mailcfg's
//	         RotateBurnerRecord, whose new label the use's effect_key draws, so a retry finds its own label and draws
//	         no second. A stop now is that push's burn, and this device's selectors for the old label retire and DNS
//	         refuses its mail as Burn's do. The vault is left alone: each site's entry keeps the address the site knows until the person
//	         changes it there (B13's sites to update), and the category, the chain of its labels, keeps every entry
//	end      EndRotatedBurners, each component pass: a rotated label of this member's past its end is burned by
//	         whichever owner device passes first, once, since the burn is a later version on the version read and a
//	         label already burned writes nothing; receivers refuse it from its end on in any case, and DNS from the
//	         same pass's PublishBurnedLabels on (mail_burner_bounce.go). It leaves the
//	         category's vault entries and mail as they are, unlike Burn, since the category lives on
//	chain    BurnerCategories maps each of this member's labels to its category's current one, the label with no
//	         successor its chain reaches: what the inbox lists a category by and counts its unread mail under (B14)
//
// Not built: the dated line with the old address in the category's notes (§15.8, Q-UI-33), since no category record
// holds notes yet (AN-8's track); the burner records' rotated and ends carry the date and address meanwhile. Nothing
// here logs an address or a label (I-13). Off the page Worker's leg, which writes no mailcfg.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The burner was rotated already: rotate the category's current address instead.
var ErrMailBurnerRotated = fmt.Errorf("mail burner: %w", ErrMailConfigRotated)

// What RotateBurner rotates.
type MailBurnerRotateArgs struct {
	// The category's current address, <name>@<blabel>.<net>.<root>, whose name the new address keeps; or its label
	// alone, where its record keeps the name, as a rotated label's does.
	Address string
	// The old address stops receiving and burns now, rather than after MailBurnerSettings.RotationKeep.
	StopNow bool
	// What the outward action carries to the gate (I-8).
	Action MailConfigActionArgs
}

// What RotateBurner made.
type MailBurnerRotated struct {
	// The category's new current address, <name>@<new blabel>.<net>.<root>, and its label.
	Address string
	Label   string
	// The address it replaced, and its label.
	PreviousAddress string
	PreviousLabel   string
	// When the previous address stops receiving and burns, ms since the epoch: now, for a stop now.
	EndsMillis uint64
	Current    *MailBurnerInfo
	Previous   *MailBurnerInfo
}

// Rotates a category's address (the file header's rotate row). An outward action, which may answer
// *ApprovalPendingError; ErrMailConfigBurned for a burned address. An address rotated already answers that rotation
// where it is asked again in the same mode and its new label is still current, and ErrMailBurnerRotated otherwise.
func (self *MailClient) RotateBurner(ctx context.Context, args *MailBurnerRotateArgs) (*MailBurnerRotated, error) {
	settings := self.burnerSettings()
	if args == nil {
		return nil, fmt.Errorf("%w: no address", ErrMailBurnerInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatMailbox); err != nil {
		return nil, err
	}
	label, err := self.burnerLabelOf(args.Address)
	if err != nil {
		return nil, err
	}
	name := ""
	if localPart, _, ok := strings.Cut(dnsAsciiLower(strings.TrimSpace(args.Address)), "@"); ok {
		name = localPart
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	if binding.Api == nil {
		return nil, fmt.Errorf("%w: no api to read the burner limits through", ErrMailUnbound)
	}
	row := self.networkRow()
	if binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" || row.Label == "" {
		return nil, ErrMailConfigNoZone
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	burners, err := config.Burners()
	if err != nil {
		return nil, err
	}
	// the label as its path reads now, not as the followed table last saw it: a lost answer's rotation shows here
	rotated, err := config.Burner(ctx, label)
	if errors.Is(err, ErrMailConfigAddressAbsent) {
		return nil, fmt.Errorf("%w: no burner of this member's", ErrMailBurnerInvalid)
	}
	if err != nil {
		return nil, err
	}
	if rotated.MailboxRepoId != mailboxId {
		// another member's burner is theirs to rotate
		return nil, fmt.Errorf("%w: no burner of this member's", ErrMailBurnerInvalid)
	}
	if name == "" {
		name = rotated.Name
	}
	if !ValidMailLocalPart(name) {
		return nil, fmt.Errorf("%w: no name to keep", ErrMailBurnerInvalid)
	}
	zone := MailZone{Root: strings.TrimSuffix(dnsAsciiLower(row.Root), "."), Net: dnsAsciiLower(row.Label)}
	answer := func(current *MailBurnerInfo, previous *MailBurnerInfo) *MailBurnerRotated {
		return &MailBurnerRotated{
			Address:         name + "@" + current.Label + "." + zone.Domain(),
			Label:           current.Label,
			PreviousAddress: name + "@" + label + "." + zone.Domain(),
			PreviousLabel:   label,
			EndsMillis:      previous.EndsMillis,
			Current:         current,
			Previous:        previous,
		}
	}
	if rotated.Successor != "" {
		// the same rotation asked again, a lost answer's retry among them, answers the rotation that stands while its
		// label is still the category's current one; anything else is a second rotation of an old address
		current, err := config.Burner(ctx, rotated.Successor)
		if err != nil && !errors.Is(err, ErrMailConfigAddressAbsent) {
			return nil, err
		}
		stoppedNow := rotated.EndsMillis == rotated.RotatedMillis
		if current != nil && current.Predecessor == label && current.Successor == "" &&
			current.State != protocol.MailBurnerState_MAIL_BURNER_BURNED && stoppedNow == args.StopNow {
			return answer(current, rotated), nil
		}
		return nil, ErrMailBurnerRotated
	}
	// a rotation makes a burner, so it meets a new burner's limits
	if err := self.checkBurnerLimits(ctx, binding, burners, settings, false); err != nil {
		return nil, err
	}
	keep := settings.RotationKeep
	if args.StopNow {
		keep = 0
	}
	rotation, err := config.RotateBurnerRecord(ctx, &MailRotateBurnerArgs{Label: label, Name: name, Keep: keep, Action: args.Action})
	if errors.Is(err, ErrMailConfigRotated) {
		return nil, ErrMailBurnerRotated
	}
	if err != nil {
		return nil, err
	}
	result := answer(rotation.Current, rotation.Previous)
	if args.StopNow {
		if err := self.retireBurnerSelectors(ctx, label); err != nil {
			self.log.Warningf("[mail]a rotated label's selectors did not retire yet: %v", err)
		}
		self.bounceBurned(ctx, label)
	}
	return result, nil
}

// Burns each rotated label of this member's past its end (the file header's end row): the count this device burned.
// A device that may not change the records burns none, and the first error is answered after the rest are tried.
func (self *MailClient) EndRotatedBurners(ctx context.Context) (int, error) {
	burners, err := self.Burners(ctx)
	if errors.Is(err, ErrMailNoMailbox) || errors.Is(err, ErrMailNoConfig) || errors.Is(err, ErrMailConfigNotSynced) {
		// nothing of this member's to end yet
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return 0, err
	}
	nowMillis := uint64(self.clock.Now().UnixMilli())
	burned := 0
	var firstErr error
	for _, burner := range burners {
		if burner.Successor == "" || nowMillis < burner.EndsMillis || burner.State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
			continue
		}
		testHookBarrier("mail.burner.rotation.end.before", "")
		err := config.SetBurnerState(ctx, burner.Label, protocol.MailBurnerState_MAIL_BURNER_BURNED)
		testHookBarrier("mail.burner.rotation.end.after", "")
		switch {
		case errors.Is(err, ErrMailConfigNotOwner), errors.Is(err, ErrMailConfigBurned):
			continue
		case err != nil:
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		burned += 1
		if err := self.retireBurnerSelectors(ctx, burner.Label); err != nil {
			self.log.Warningf("[mail]a rotated label's selectors did not retire yet: %v", err)
		}
	}
	return burned, firstErr
}

// Each of this member's burner labels, by label, to its category's current label (the file header's chain row). A
// label whose chain cannot be read maps to itself.
func (self *MailClient) BurnerCategories(ctx context.Context) (map[string]string, error) {
	burners, err := self.Burners(ctx)
	if err != nil {
		return nil, err
	}
	return mailBurnerCategories(burners), nil
}

// Each label of burners to the label with no successor its chain reaches within burners, itself where the chain
// leaves them or loops.
func mailBurnerCategories(burners []*MailBurnerInfo) map[string]string {
	successors := map[string]string{}
	for _, burner := range burners {
		successors[burner.Label] = burner.Successor
	}
	categories := map[string]string{}
	for _, burner := range burners {
		current := burner.Label
		for step := 0; step < len(burners); step += 1 {
			next, ok := successors[current]
			if !ok || next == "" {
				break
			}
			if _, held := successors[next]; !held {
				break
			}
			current = next
		}
		if successor := successors[current]; successor != "" {
			// a loop, or a successor this member does not hold: the label stands for itself
			current = burner.Label
		}
		categories[burner.Label] = current
	}
	return categories
}

// The category label belongs to: its chain's current label, or itself where categories does not hold it.
func mailBurnerCategoryOf(categories map[string]string, label string) string {
	if category, ok := categories[label]; ok {
		return category
	}
	return label
}

// address, <name>@<label>.<net>.<root>, at current instead of label: the same name at the category's current label.
// address as it is where its domain does not start with label.
func mailBurnerAddressAt(address string, label string, current string) string {
	localPart, domain, ok := strings.Cut(address, "@")
	if !ok {
		return address
	}
	rest, ok := strings.CutPrefix(dnsAsciiLower(domain), label+".")
	if !ok {
		return address
	}
	return localPart + "@" + current + "." + rest
}
