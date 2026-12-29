// Which authorization log a repo's key records are of (§7.9's join row, §10.5's merge row).
//
// A device that joins another store follows that store's log and keeps its keychain, so its records of a repo can be of
// another log than the state a flow runs at. Beside them stands the log they are of, A_0. A flow that takes, rotates or
// hands on a repo's keys runs only at a state of that log. The records themselves stay as they are, and what they open
// stays readable, since a device reads by them what it kept.
//
//	written  before the first generation of the repo is kept, by the flow that keeps it (startRecordsLog). A name with
//	         no generation beside it is what a cut left, and the next first generation writes it again
//	unnamed  records older than this rule, and what a cut in takeForm leaves. Each flow judges them: the pin of the
//	         newest generation this device accepted, a carried one's by its form's (movedFloor), lies on the state's
//	         chain, and then their log is named. A pin before what the state retains tells nothing. They are then of the
//	         log the device enrolled in, the only one it followed before its first join
//	moved    a verified GroupForm that carries the ladder of the records' log takes them along (adoptReformInFlow), on
//	         the word of a device of that log alone (checkCarrier; owner decisions 1259 and 1263)
//	refused  a repo of the state whose records are of another log isn't followed, and nothing this device does by itself
//	         ends that: it raises an alarm (alarmOtherLog)
//	coming   a merge names a repo in its new log before it forms the group there that carries the ladder. Until gkm has
//	         a group of the repo, and while its form there says that it carries a ladder, which a sync judges, the flows
//	         are refused all the same, with no alarm (refuseOtherLog)

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The repo's key records are of another log than the state. Nothing of the two compares, so it is no fork.
var errGkmOtherLog = fmt.Errorf("%w: the repo's key records are of another log", ErrGkmAuthOffChain)

// A verified state that tells which log it is of: A_0, the SHA-256 of its Signed Genesis. ConfigState does. The records
// of a state that doesn't are judged by their pins alone.
type GkmLogView interface {
	GenesisSha256() []byte
}

// The state's A_0, nil for a state that doesn't tell it.
func gkmStateLog(state GkmAuthView) []byte {
	if view, ok := state.(GkmLogView); ok {
		if log := view.GenesisSha256(); len(log) == sha256.Size {
			return log
		}
	}
	return nil
}

// The keychain name of the log a repo's records are of.
func gkmLogRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "log")
}

// The log the repo's records are of, nil where none is named yet.
func (self *GkmGroupClient) recordsLog(repoId Id) ([]byte, error) {
	return self.records.log(repoId)
}

// Names the log the repo's records are of.
func (self *GkmGroupClient) putRecordsLog(repoId Id, log []byte) error {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgottenIn(repoId, log); err != nil {
		return err
	}
	return self.args.Secrets.Put(gkmLogRecordName(repoId), append([]byte{gkmRecordVersion}, log...))
}

// Names state's log as the one of the repo's records, before a flow keeps the first generation of them; checkRecordsLog
// where this device holds one already. The name comes first, so no cut leaves a generation without it. The caller holds
// the group's flow.
func (self *gkmGroupManager) startRecordsLog(ctx context.Context, state GkmAuthView) error {
	client := self.client
	switch _, err := client.newestHeldGeneration(self.repoId); {
	case err == nil:
		return self.checkRecordsLog(ctx, state)
	case !errors.Is(err, ErrGkmKeyMissing):
		return err
	}
	log := gkmStateLog(state)
	if log == nil {
		return nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil || bytes.Equal(named, log) {
		return err
	}
	return client.putRecordsLog(self.repoId, log)
}

// Nil where the repo's records are of state's log, or this device holds no generation of the repo; errGkmOtherLog,
// alarmed, where they are of another. The caller holds the group's flow.
func (self *gkmGroupManager) checkRecordsLog(ctx context.Context, state GkmAuthView) error {
	client := self.client
	log := gkmStateLog(state)
	if log == nil {
		return nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil || bytes.Equal(named, log) {
		return err
	}
	newest, err := client.newestHeldGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	if named != nil {
		return self.refuseOtherLog(ctx, state, newest)
	}
	floor, err := self.recordsFloor(newest)
	if err != nil {
		return err
	}
	switch standing := gkmPinStanding(state, floor); {
	case errors.Is(standing, ErrGkmAuthOffChain):
		return self.refuseOtherLog(ctx, state, newest)
	case errors.Is(standing, ErrGkmAuthAhead):
		// the state may lag its own log: each flow waits by the pin's position
		return nil
	case standing != nil && client.args.EnrolledLog != nil:
		enrolled, err := client.args.EnrolledLog()
		if err != nil {
			return fmt.Errorf("the log this sidecar enrolled in: %w", err)
		}
		if len(enrolled) != 0 && !bytes.Equal(enrolled, log) {
			return self.refuseOtherLog(ctx, state, newest)
		}
	}
	return client.putRecordsLog(self.repoId, log)
}

// The authorization pin that tells the log of records that name none: the pinned generation's, or its form's for a
// carried one, and newest's own where none is pinned, as a first generation that failed its checks leaves it.
func (self *gkmGroupManager) recordsFloor(newest *gkmHeldGeneration) (*bridge.AuthPin, error) {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && pins.generation == 0 {
		return newest.generation.Rotate.GetAuth(), nil
	}
	if err != nil {
		return nil, err
	}
	floor, _, moved, err := self.movedFloor(pins, pins.generation)
	if err != nil || moved {
		return floor, err
	}
	held, err := client.heldGeneration(self.repoId, pins.generation)
	if errors.Is(err, ErrGkmKeyMissing) {
		held, err = newest, nil
	}
	if err != nil {
		return nil, err
	}
	return held.generation.Rotate.GetAuth(), nil
}

// errGkmOtherLog, alarmed once gkm has a group of the repo whose form carries no ladder: the form of a merge's group takes
// the records along, and this device refuses nothing of a repo whose keys aren't there yet. Whether a form that carries one
// may take them adoptReformInFlow judges, with an alarm of its own. Where gkm gives no answer, the next flow asks again.
func (self *gkmGroupManager) refuseOtherLog(ctx context.Context, state GkmAuthView, newest *gkmHeldGeneration) error {
	if self.otherLogAlarmed || state.Repo(self.repoId) == nil {
		return errGkmOtherLog
	}
	form, err := self.client.serviceForm(ctx, self.repoId, Id{})
	if err == nil && form == nil || ctx.Err() != nil || errors.Is(err, ErrGkmUnavailable) {
		return errGkmOtherLog
	}
	body := &protocol.GroupForm{}
	if err == nil && proto.Unmarshal(form.GetBody(), body) == nil && len(body.GetMoved()) != 0 {
		return errGkmOtherLog
	}
	return self.alarmOtherLog(state, newest)
}

// errGkmOtherLog, with an alarm the first time this process meets it for a repo that state holds: this device goes on
// reading what it kept of the repo and follows it no further. A repo of the other log alone is nothing to follow here.
func (self *gkmGroupManager) alarmOtherLog(state GkmAuthView, newest *gkmHeldGeneration) error {
	if !self.otherLogAlarmed && state.Repo(self.repoId) != nil {
		self.otherLogAlarmed = true
		self.client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: Id(newest.generation.Rotate.GetGroupId()),
			Generation: newest.generation.Rotate.GetGeneration(), SidecarId: self.client.args.SidecarId,
			Reason: GkmRefusalLog, Detail: "this device's keys of the repo are of another log",
		})
	}
	return errGkmOtherLog
}

// Whether forms verified at state may take the repo's records along: one that carries another log's ladder only where
// the records are of that log, and any other only where they are of state's. carried holds the forms of the walk that
// carry one, the nearest to this device's group last. Records with no log named go with either, as their ladder still
// has to match the form's.
func (self *gkmGroupManager) checkFormLog(ctx context.Context, state GkmAuthView, carried []*gkmVerifiedForm) error {
	if len(carried) == 0 {
		return self.checkRecordsLog(ctx, state)
	}
	named, err := self.client.recordsLog(self.repoId)
	if err != nil || named == nil || bytes.Equal(named, carried[len(carried)-1].moved.SourceGenesis[:]) {
		return err
	}
	newest, err := self.client.newestHeldGeneration(self.repoId)
	if err != nil {
		return err
	}
	return self.alarmOtherLog(state, newest)
}

// Whether form's signer may take this device's keys to the log form is in, by the log they are of: the signer signed
// with the key it was admitted with there, and at the newest state this device verified of it the signer may form the
// repo's group, or is this device, which stands there. One removed there counts no more, whenever it signed. It answers
// that state.
// Where this device keeps no state of that log it takes only a form it signed itself (owner decision 1263), and
// answers a nil state. ErrGkmNotWriter or ErrGkmNoRepo for any other.
func (self *GkmGroupClient) checkCarrier(repoId Id, form *gkmVerifiedForm) (GkmAuthView, error) {
	var source GkmAuthView
	if self.args.SourceAuth != nil {
		source = self.args.SourceAuth(form.moved.SourceGenesis[:])
	}
	own := form.signerId == self.args.SidecarId
	if source == nil {
		if !own || len(self.args.IdentityPublicKey) == 0 {
			return nil, fmt.Errorf("%w: a carried ladder from a log this device keeps no state of", ErrGkmNotWriter)
		}
		return nil, form.signedBy(self.args.IdentityPublicKey)
	}
	if log := gkmStateLog(source); log != nil && !bytes.Equal(log, form.moved.SourceGenesis[:]) {
		return nil, fmt.Errorf("%w: a state of another log than the carried ladder's", ErrGkmAuthOffChain)
	}
	publicKey, err := GkmIdentityKeys(source)(form.signerId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGkmNotWriter, err)
	}
	if err := form.signedBy(publicKey); err != nil {
		return nil, err
	}
	return source, self.carrierAllowed(source, repoId, form.signerId)
}

// Whether the sidecar may take the repo's keys out of the log that source is a state of: as one that may form the repo's
// group there, or as this device, which stands there. ErrGkmNotWriter or ErrGkmNoRepo for any other.
func (self *GkmGroupClient) carrierAllowed(source GkmAuthView, repoId Id, carrierId Id) error {
	if carrierId == self.args.SidecarId && gkmRowStanding(source.SidecarRow(carrierId)) {
		return nil
	}
	return GkmFormSignerAllowed(source, repoId, carrierId)
}

// ErrGkmNotWriter unless publicKey verifies the form.
func (self *gkmVerifiedForm) signedBy(publicKey []byte) error {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.signedBytes, signed); err != nil {
		return fmt.Errorf("%w: a GroupForm", ErrGkmMalformed)
	}
	if err := bridge.VerifySigned(signed, gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, bridge.SignedKeyAlgSigning, publicKey); err != nil {
		return fmt.Errorf("%w: %w", ErrGkmNotWriter, err)
	}
	return nil
}

// checkCarrier for a form gkm serves for a group this device reads, before it is kept: a device that holds a generation
// the form's ladder reaches takes the form as it takes one that moves its pins, unless it kept that very form already. A
// device that holds none takes the ladder from the new log, and has nothing of the old one to give. A refusal is
// alarmed.
func (self *GkmGroupClient) checkServedCarrier(repoId Id, form *gkmVerifiedForm) error {
	if form.moved == nil {
		return nil
	}
	if kept, err := self.adoptedForm(repoId); err != nil || kept != nil && bytes.Equal(kept.signedBytes, form.signedBytes) {
		return err
	}
	names, err := self.args.Secrets.List(gkmRepoRecordName(repoId, "gen/"))
	if err != nil {
		return err
	}
	// 20-digit names sort as numbers
	if len(names) == 0 || gkmGenerationRecordName(repoId, form.generation) < names[0] {
		return nil
	}
	_, err = self.checkCarrier(repoId, form)
	if errors.Is(err, ErrGkmNotWriter) || errors.Is(err, ErrGkmNoRepo) {
		return self.refuseForm(repoId, form, gkmRefuse(GkmRefusalSigner, gkmCarrierRefusal))
	}
	return err
}

// The detail of an alarm for a carried form checkCarrier refuses.
const gkmCarrierRefusal = "a carried ladder whose signer this device can't hold to the log it comes from"
