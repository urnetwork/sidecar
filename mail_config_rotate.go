//go:build !ios_extension

// §15.9's Rotation in mailcfg (owner decisions 911 and 912; DESIGN-UI.md's B13 and B14, UI-6, Q-UI-33; AN-10;
// MAIL-FORMAT.md's mailcfg): a category is a chain of burner/ records, each label naming the one it replaced and the
// one that replaced it.
//
//	rotate   RotateBurnerRecord is an outward action as a new burner is (I-8): alias_create with the local part the
//	         address keeps and the label it replaces, so an approver sees which address changes, and the gate, which
//	         answers an action it has done before by that use's outcome, takes no rotation for the category's creation
//	         or for an earlier rotation. Its effect draws the new label from the use's effect_key as a new burner's is
//	         drawn, and writes two paths in one push, all or none: the new label's record, created only if its path
//	         never stood, naming the old label its predecessor, and the old label's next version, on the version read,
//	         naming the new one its successor with rotated and ends. So no label is ever made that its category does
//	         not name, two devices rotating one label at once leave one successor, and the loser's label never stood,
//	         so it is free to draw again
//	retry    before it tries any label, the effect looks for one an earlier run under the same key created with this
//	         predecessor, which a lost answer or a restart leaves standing: the rotation is then done, and no second
//	         label is drawn. A key's label with another predecessor is not this rotation's, and is passed over
//	end      ends is rotated plus the keep, or rotated itself when the person stops it now, whose version is also the
//	         burn. A label with a successor answers as a burned one from ends on (lookupOf), whether or not a device
//	         has burned it yet, so the receivers stop on time with no owner device online; EndRotatedBurners' burn
//	         is SetBurnerState's, on the version read, so a second device past ends finds it burned and writes nothing
//	format   successor, rotated and ends are set together, once, and never change again; predecessor is set at
//	         creation and never changes; name may only be set where it was empty (mailBurnerRotationChangeAllowed)
//
// Nothing here logs a label or an address (I-13). On every leg but the extension's, as mailcfg's reader is.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The label already has a successor: a category rotates from its current address only.
var ErrMailConfigRotated = errors.New("mail config: the label was rotated already")

// What RotateBurnerRecord rotates.
type MailRotateBurnerArgs struct {
	// The category's current label, which the rotation ends.
	Label string
	// The local part the category's address keeps: the action's alias, which an approver sees.
	Name string
	// How long the old label keeps receiving; 0 stops it now, burning it in the rotation's own push.
	Keep   time.Duration
	Action MailConfigActionArgs
}

// What RotateBurnerRecord made: the new label's record and the old one's, as they stand after it.
type MailBurnerRotation struct {
	Current  *MailBurnerInfo
	Previous *MailBurnerInfo
}

// Whether a burner record's rotation fields are in shape for its own label (the file header's format row).
func mailBurnerRotationValid(label string, burner *protocol.MailBurner) bool {
	if name := burner.GetName(); name != "" && !ValidMailLocalPart(name) {
		return false
	}
	if !mailBurnerSpareValid(burner) {
		return false
	}
	for _, other := range []string{burner.GetPredecessor(), burner.GetSuccessor()} {
		if other == "" {
			continue
		}
		if other == label {
			return false
		}
		if _, err := MailBurnerPath(other); err != nil {
			return false
		}
	}
	rotated := burner.GetSuccessor() != ""
	if rotated != (burner.GetRotated() != 0) || rotated != (burner.GetEnds() != 0) {
		return false
	}
	return burner.GetEnds() >= burner.GetRotated() && (burner.GetPredecessor() == "" || burner.GetPredecessor() != burner.GetSuccessor())
}

// Whether next's rotation fields may follow record's (the file header's format row).
func mailBurnerRotationChangeAllowed(record *protocol.MailBurner, next *protocol.MailBurner) bool {
	if record.GetPredecessor() != next.GetPredecessor() || !mailBurnerSpareChangeAllowed(record, next) {
		return false
	}
	if record.GetName() != "" && record.GetName() != next.GetName() {
		return false
	}
	if record.GetSuccessor() != "" {
		return record.GetSuccessor() == next.GetSuccessor() && record.GetRotated() == next.GetRotated() &&
			record.GetEnds() == next.GetEnds()
	}
	return true
}

// Whether a rotated label's time to receive has ended at now.
func mailBurnerEnded(burner *protocol.MailBurner, now time.Time) bool {
	return burner.GetSuccessor() != "" && burner.GetEnds() <= uint64(now.UnixMilli())
}

// One burner label as a reader honors it.
func (self *MailConfig) burnerInfo(label string, record *mailConfigRecord, now time.Time) *MailBurnerInfo {
	return &MailBurnerInfo{
		Label:            label,
		State:            record.burner.GetState(),
		MailboxRepoId:    record.mailboxRepoId,
		Replying:         record.burner.GetReplying(),
		CreatedMillis:    record.burner.GetCreated(),
		CreatorSidecarId: record.creatorSidecarId,
		Granted:          self.honors(record.creatorSidecarId, record.alias, record.mailboxRepoId, now),
		Name:             record.burner.GetName(),
		Predecessor:      record.burner.GetPredecessor(),
		Successor:        record.burner.GetSuccessor(),
		RotatedMillis:    record.burner.GetRotated(),
		EndsMillis:       record.burner.GetEnds(),
		SpareOf:          mailBurnerSpareOf(record.burner),
	}
}

// One burner label as a read of its path now finds it, the table taking what it read: ErrMailConfigAddressAbsent for
// a label no record a reader honors holds.
func (self *MailConfig) Burner(ctx context.Context, label string) (*MailBurnerInfo, error) {
	name, ok := mailConfigBurnerName(label)
	if !ok {
		return nil, fmt.Errorf("%w: no burner label", ErrMailConfigInvalid)
	}
	replay, err := self.refresh(ctx, name)
	if err != nil {
		return nil, err
	}
	if replay.record == nil || replay.record.burner == nil {
		return nil, ErrMailConfigAddressAbsent
	}
	return self.burnerInfo(name.key, replay.record, self.clock.Now()), nil
}

// Rotates a category's current label (the file header's rotate row): an outward action, which may answer
// *ApprovalPendingError. ErrMailConfigRotated where the label has a successor already, ErrMailConfigBurned where it is
// burned, ErrMailConfigNotOwner on a device that may not change it; ErrMailConfigNoGate until a label drawer is
// installed.
func (self *MailConfig) RotateBurnerRecord(ctx context.Context, args *MailRotateBurnerArgs) (*MailBurnerRotation, error) {
	if args == nil || args.Keep < 0 {
		return nil, fmt.Errorf("%w: no rotation", ErrMailConfigInvalid)
	}
	old, ok := mailConfigBurnerName(args.Label)
	if !ok {
		return nil, fmt.Errorf("%w: no burner label", ErrMailConfigInvalid)
	}
	if !ValidMailLocalPart(args.Name) {
		return nil, ErrMailLocalPartInvalid
	}
	hasDrawer := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.burnerLabels != nil
	}()
	if !hasDrawer {
		return nil, fmt.Errorf("%w: no burner label drawer", ErrMailConfigNoGate)
	}
	if err := self.store.Writable(ctx); err != nil {
		return nil, err
	}
	// refused before any approval is asked for: what the effect would refuse anyway
	replay, err := self.refresh(ctx, old)
	if err != nil {
		return nil, err
	}
	if _, err := self.rotatable(replay); err != nil {
		return nil, err
	}
	effect := &mailConfigRotateBurnerEffect{config: self, old: old, name: args.Name, keep: args.Keep}
	canonical := &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: args.Name, FollowsLabel: old.key}
	outcome, err := self.authorize(ctx, canonical, effect, &args.Action)
	if err != nil {
		return nil, err
	}
	_, label, ok := parseMailConfigEffectRef(outcome.EffectRef)
	current, currentOk := mailConfigBurnerName(label)
	if !ok || !currentOk {
		// the gate answered a use that made no burner
		return nil, ErrMailConfigNotMade
	}
	currentReplay, err := self.refresh(ctx, current)
	if err != nil {
		return nil, err
	}
	previousReplay, err := self.refresh(ctx, old)
	if err != nil {
		return nil, err
	}
	if currentReplay.record == nil || currentReplay.record.burner == nil || previousReplay.record == nil || previousReplay.record.burner == nil {
		return nil, ErrMailConfigAddressAbsent
	}
	if currentReplay.record.burner.GetPredecessor() != old.key || previousReplay.record.burner.GetSuccessor() != current.key {
		// the gate answered a use this rotation did not make: never a label its category does not name
		return nil, ErrMailConfigNotMade
	}
	now := self.clock.Now()
	return &MailBurnerRotation{
		Current:  self.burnerInfo(current.key, currentReplay.record, now),
		Previous: self.burnerInfo(old.key, previousReplay.record, now),
	}, nil
}

// The record a replay of a category's current label holds, if this device may rotate it now.
func (self *MailConfig) rotatable(replay *mailConfigReplay) (*mailConfigRecord, error) {
	record := replay.record
	switch {
	case record == nil || record.burner == nil:
		return nil, ErrMailConfigAddressAbsent
	case !self.mayChange(record.mailboxRepoId):
		return nil, ErrMailConfigNotOwner
	case record.burner.GetState() == protocol.MailBurnerState_MAIL_BURNER_BURNED || record.removedForever:
		return nil, ErrMailConfigBurned
	case record.burner.GetSuccessor() != "":
		return nil, ErrMailConfigRotated
	case !replay.standing || !record.lifeHonored:
		// a file no reader honors stands where the record's was: a later version of it would count for nothing
		return nil, fmt.Errorf("%w: a record no reader honors stands at its path", ErrMailConfigAddressTaken)
	}
	return record, nil
}

// The alias_create effect of one rotation (the file header's rotate and retry rows).
type mailConfigRotateBurnerEffect struct {
	config *MailConfig
	old    *mailConfigName
	name   string
	keep   time.Duration
}

// Whether the life a replay of name read is a label this key created to replace the old one.
func (self *mailConfigRotateBurnerEffect) rotatedBy(replay *mailConfigReplay, name *mailConfigName, effectKey []byte) bool {
	config := self.config
	decode := func(content []byte) *mailConfigRecord { return config.decodeRecord(name, content) }
	if !replay.createdBy(config.sidecarId, effectKey, nil, decode) {
		return false
	}
	record := decode(replay.lifeContent)
	return record != nil && record.burner != nil && record.burner.GetPredecessor() == self.old.key
}

// See SidecarEffectStanding.
func (self *mailConfigRotateBurnerEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return self.config.burnerStands(ctx, effectRef)
}

// Takes the first of the key's labels whose path never stood, or the one an earlier run under the key took.
func (self *mailConfigRotateBurnerEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	config := self.config
	notDone := func(err error) ([]byte, error) {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	drawer := func() MailBurnerLabelsFunction {
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		return config.burnerLabels
	}()
	if drawer == nil {
		return notDone(fmt.Errorf("%w: no burner label drawer", ErrMailConfigNoGate))
	}
	labels := drawer(effectKey)
	if maxCount := max(config.settings.BurnerCandidateMaxCount, 1); maxCount < len(labels) {
		labels = labels[:maxCount]
	}
	names := []*mailConfigName{}
	for _, label := range labels {
		if name, ok := mailConfigBurnerName(label); ok && label != self.old.key {
			names = append(names, name)
		}
	}
	if 0 < len(effectKey) {
		// an earlier run under this key rotated the label: found before any label is tried again
		for _, name := range names {
			replay, err := config.replay(ctx, name, nil)
			if err != nil {
				return nil, err
			}
			if self.rotatedBy(replay, name, effectKey) {
				return mailConfigEffectRef(replay.lifeVersion, name.key), nil
			}
		}
	}
	// the new label leads to the old one's mailbox, which no version of a record changes
	held, _ := config.heldRecord(self.old)
	if held == nil {
		return notDone(ErrMailConfigAddressAbsent)
	}
	refusal := fmt.Errorf("%w: no label", ErrMailConfigAddressTaken)
	conflictCount := 0
	epochWaitCount := 0
	for index := 0; index < len(names); {
		name := names[index]
		if !config.mayCreate(name.alias, held.mailboxRepoId) {
			refusal = ErrMailConfigNoGrant
			index += 1
			continue
		}
		replay, err := config.replay(ctx, name, nil)
		if err != nil {
			return nil, err
		}
		if replay.everStood {
			// a label in use, burned or removed: never reissued, and the next is tried
			index += 1
			continue
		}
		oldReplay, err := config.refresh(ctx, self.old)
		if err != nil {
			return nil, err
		}
		record, err := config.rotatable(oldReplay)
		if err != nil {
			return notDone(err)
		}
		now := uint64(config.clock.Now().UnixMilli())
		previous := proto.Clone(record.burner).(*protocol.MailBurner)
		previous.Successor = name.key
		previous.Rotated = now
		previous.Ends = now + uint64(self.keep.Milliseconds())
		if previous.Name == "" {
			previous.Name = self.name
		}
		if self.keep == 0 {
			// stop now: this version is the burn too
			previous.State = protocol.MailBurnerState_MAIL_BURNER_BURNED
		}
		current := &protocol.MailBurner{
			Mailbox:     record.mailboxRepoId.Bytes(),
			State:       protocol.MailBurnerState_MAIL_BURNER_LIVE,
			Created:     now,
			EffectKey:   bytes.Clone(effectKey),
			Name:        self.name,
			Predecessor: self.old.key,
		}
		currentContent, err := proto.MarshalOptions{Deterministic: true}.Marshal(current)
		if err != nil {
			return notDone(err)
		}
		previousContent, err := proto.MarshalOptions{Deterministic: true}.Marshal(previous)
		if err != nil {
			return notDone(err)
		}
		testHookBarrier("mail.config.rotate.before", "")
		versions, err := config.store.Write(ctx, []*mailStoreWrite{
			{Path: name.path, Content: currentContent, CreateOnce: true},
			{Path: self.old.path, Content: previousContent, IfVersion: oldReplay.headVersion},
		})
		testHookBarrier("mail.config.rotate.after", "")
		switch {
		case err == nil:
			return mailConfigEffectRef(versions[0], name.key), nil
		case errors.Is(err, ErrMailStoreConflict):
			// nothing was written: a label another took is passed over, and an old label that moved is read again
			if mailStoreConflictOn(err, name.path) {
				index += 1
				continue
			}
			if conflictCount += 1; config.settings.WriteRetryCount < conflictCount {
				return notDone(err)
			}
		case errors.Is(err, ErrEvsPathEpochDue):
			if epochWaitCount += 1; config.settings.EpochDueRetryCount < epochWaitCount {
				return notDone(err)
			}
			select {
			case <-ctx.Done():
				return notDone(ctx.Err())
			case <-config.clock.After(config.settings.EpochDueRetryInterval):
			}
		case IsMailDirectoryFull(err), evsWriteRefusedForGood(err):
			return notDone(err)
		default:
			// an attempt whose answer was lost may still commit: uncertain, and a retry under the key finds it
			return nil, err
		}
	}
	return notDone(refusal)
}
