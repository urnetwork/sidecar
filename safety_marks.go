//go:build !ios_extension && !sidecar_http

// "This should have been asked" (DESIGN-COMPUTE §27.9): what the person says of an act their check approved, and what
// follows from it. A mark only ever narrows:
//
//	run    the check approves nothing more in that run, for good
//	place  the check approves nothing more that goes to the same place (SafetyPlaceOf): the site, the enclave, the
//	       calendar, the connected service, or support. That ends once the person has approved such a request
//	       themselves, after the mark. There is no other way back, so a tap can't widen what goes on without them
//
// The marks are the member's, in their harness config's auto_marks beside the approvals key, so each of their devices and
// enclaves holds to them from its next read. They are written on the person's act alone, from any device that may approve
// for them, a browser too, which is asked for no passkey since nothing opens. Each mark carries the run and the place, so
// a decision reads the record only where one of them fits it: to look for the person's own approval since.
//
// A version of the config that counts no longer, since the device that wrote it was removed, takes its marks with it.
// Until the person answers for that device, their approvals are at ask, so nothing passes by its loss unseen.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The config's key of the marks.
const harnessAutoMarksKey = "auto_marks"

// The place of every message to support, which goes to one recipient.
const safetyPlaceSupport = "support"

var (
	// The member's record holds no act of that id that a check approved.
	ErrSafetyMarkUnknown = errors.New("the record holds no such act approved by the check")
	// The marks don't read.
	errSafetyMarksUnread = fmt.Errorf("%w: auto_marks does not read", ErrHarnessConfigUnreadable)
)

// One act of which the person said that it should have been asked.
type SafetyMark struct {
	ApprovalId Id `json:"approval_id"`
	// The run it was in, nil for none.
	RunId *Id `json:"run_id,omitempty"`
	// The action's kind and the place it went to, as SafetyPlaceOf names it; empty for one that names none.
	Kind  SidecarActionKind `json:"kind"`
	Place string            `json:"place,omitempty"`
	// When the person said it, Unix milliseconds.
	TimeMillis int64 `json:"time_ms"`
}

// The place an action goes to, by which a mark and a later request are the same: the destination of kinds 23 to 25, the
// connection of kind 26, support for kind 27; empty for an action that names none.
func SafetyPlaceOf(action *protocol.CanonicalAction) string {
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionServiceWrite:
		if connection := action.GetServiceCall().GetConnection(); len(connection) == recordIdByteCount {
			return recordIdOf(connection).String()
		}
		return ""
	case SidecarActionSupportSend:
		return safetyPlaceSupport
	}
	destination, err := SafetyDestinationOf(action)
	if err != nil || destination == nil {
		return ""
	}
	return destination.Key
}

// What a mark stands against, by kind and place.
func (self *SafetyMark) fits(kind SidecarActionKind, place string) bool {
	return self.Place != "" && self.Kind == kind && self.Place == place
}

// The marks of config, oldest first, none where it holds no key.
func readSafetyMarks(config *MemberHarnessConfigRead) ([]*SafetyMark, error) {
	raw, present := config.Key(harnessAutoMarksKey)
	if !present {
		return []*SafetyMark{}, nil
	}
	marks := []*SafetyMark{}
	if err := json.Unmarshal(raw, &marks); err != nil || slices.Contains(marks, nil) {
		return nil, errSafetyMarksUnread
	}
	return marks, nil
}

// Adds mark, which stays as it is where that act has one, holding the config to maxCount: past it goes the oldest mark
// whose place a newer one covers, else the oldest.
func safetyMarkChange(mark *SafetyMark, maxCount int) MemberHarnessConfigChange {
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		marks, err := readSafetyMarks(config)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(marks, func(held *SafetyMark) bool { return held.ApprovalId == mark.ApprovalId }) {
			return nil, nil
		}
		marks = append(marks, mark)
		for maxCount < len(marks) {
			covered := slices.IndexFunc(marks, func(older *SafetyMark) bool {
				return older.Place == "" || slices.ContainsFunc(marks, func(newer *SafetyMark) bool {
					return newer != older && older.TimeMillis <= newer.TimeMillis && newer.fits(older.Kind, older.Place)
				})
			})
			marks = slices.Delete(marks, max(covered, 0), max(covered, 0)+1)
		}
		data, err := json.Marshal(marks)
		if err != nil {
			return nil, err
		}
		return []*MemberHarnessConfigEdit{{Path: []string{harnessAutoMarksKey}, Value: data}}, nil
	}
}

// The person's marks at a decision (SafetyMarks is one).
type SafetyMarkSource interface {
	// Whether a mark stands against runId, and whether one stands against kind's place. An error asks.
	Marked(ctx context.Context, memberId Id, runId Id, kind SidecarActionKind, place string) (run bool, at bool, err error)
}

// The member's marks as this device reads them (see the file comment).
type SafetyMarks struct {
	read     func(ctx context.Context) (*SafetyApprovalSettings, error)
	vault    func() (*SafetyVault, error)
	settings *SafetySettings
}

// The marks over read, whose settings carry them, and the member's vault.
func NewSafetyMarks(read func(ctx context.Context) (*SafetyApprovalSettings, error), vault func() (*SafetyVault, error), settings *SafetySettings) (*SafetyMarks, error) {
	if read == nil || vault == nil {
		return nil, errors.New("the marks need the member's settings and their vault")
	}
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyMarks{read: read, vault: vault, settings: settings}, nil
}

// See SafetyMarkSource.
func (self *SafetyMarks) Marked(ctx context.Context, memberId Id, runId Id, kind SidecarActionKind, place string) (bool, bool, error) {
	readCtx, cancel := context.WithTimeout(ctx, self.settings.ModeReadTimeout)
	defer cancel()
	settings, err := self.read(readCtx)
	if err != nil {
		return false, false, err
	}
	if settings == nil || settings.memberId != memberId || memberId == (Id{}) {
		return false, false, errors.New("the marks read are not this member's")
	}
	if settings.marksErr != nil {
		return false, false, settings.marksErr
	}
	run, sinceMillis := false, int64(-1)
	for _, mark := range settings.marks {
		run = run || mark.RunId != nil && *mark.RunId == runId
		if mark.fits(kind, place) {
			sinceMillis = max(sinceMillis, mark.TimeMillis)
		}
	}
	if sinceMillis < 0 {
		return run, false, nil
	}
	approved, err := self.approvedSince(memberId, kind, place, sinceMillis)
	if err != nil {
		return run, true, err
	}
	return run, !approved, nil
}

// Whether the member's record holds the person's own approval of a request of kind to place after sinceMillis.
func (self *SafetyMarks) approvedSince(memberId Id, kind SidecarActionKind, place string, sinceMillis int64) (bool, error) {
	vault, err := self.vault()
	if err != nil {
		return false, err
	}
	if vault == nil || vault.Reader == nil || vault.MemberId != memberId {
		return false, errors.New("this device reads no record of the member's")
	}
	entries, _ := vault.Reader.EntriesOfKinds(vault.LogId, 0, RecordKindApproval, RecordKindApprovalDecision)
	fits := map[Id]bool{}
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		switch entry.Kind() {
		case RecordKindApproval:
			if request, err := ParseStoredApprovalRequest(entry.Body); err == nil && SidecarActionKind(request.Action.Action.GetKind()) == kind &&
				SafetyPlaceOf(request.Action.Action) == place {
				fits[recordIdOf(request.Request.GetApprovalId())] = true
			}
		case RecordKindApprovalDecision:
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err == nil && sinceMillis < entry.Header.Header.GetTimeMillis() && fits[recordIdOf(decision.Decision.GetApprovalId())] &&
				safetyPersonApproved(decision.Decision) {
				return true, nil
			}
		}
	}
	return false, nil
}

// Whether decision is the person's own approval: on their device, by their presence or in the harness; never the
// check's, and never a computer's own unlock, which approves its one act (approval_unlock.go).
func safetyPersonApproved(decision *protocol.ApprovalDecision) bool {
	switch protocol.ApprovalChannel(decision.GetChannel()) {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS:
		return !decision.GetAuto() && protocol.ApprovalVerdict(decision.GetDecision()) == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	}
	return false
}

// The mark of approvalId in vault at millis: an act of the member's that a check approved, else ErrSafetyMarkUnknown.
func safetyMarkOf(vault *SafetyVault, approvalId Id, millis int64) (*SafetyMark, error) {
	entries, _ := vault.Reader.EntriesOfKinds(vault.LogId, 0, RecordKindApproval, RecordKindApprovalDecision)
	mark, approved := (*SafetyMark)(nil), false
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		switch entry.Kind() {
		case RecordKindApproval:
			request, err := ParseStoredApprovalRequest(entry.Body)
			if err != nil || recordIdOf(request.Request.GetApprovalId()) != approvalId {
				continue
			}
			action := request.Action.Action
			mark = &SafetyMark{ApprovalId: approvalId, Kind: SidecarActionKind(action.GetKind()), Place: SafetyPlaceOf(action), TimeMillis: millis}
			if runId := request.Request.GetRunId(); len(runId) == recordIdByteCount {
				id := recordIdOf(runId)
				mark.RunId = &id
			}
		case RecordKindApprovalDecision:
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err != nil || recordIdOf(decision.Decision.GetApprovalId()) != approvalId {
				continue
			}
			_, auto := SafetyDecisionNoteOf(decision, "")
			approved = approved || auto
		}
	}
	if mark == nil || !approved {
		return nil, ErrSafetyMarkUnknown
	}
	return mark, nil
}

// Saves the person's word that approvalId, which a check approved, should have been asked (see the file comment). args
// must be the person's confirmed act. Saying it again changes nothing.
func (self *Sidecar) MarkSafetyApproval(ctx context.Context, args *MemberHarnessConfigUpdateArgs, approvalId Id) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	component, err := self.Safety()
	if err != nil {
		return err
	}
	vault, err := component.vault()
	if err != nil {
		return err
	}
	if syncer, ok := vault.Reader.(safetyHistorySyncer); ok {
		if err := syncer.Sync(ctx, vault.LogId); err != nil {
			return err
		}
	}
	mark, err := safetyMarkOf(vault, approvalId, component.clock.Now().UnixMilli())
	if err != nil {
		return err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	// it opens nothing, so a browser asks for no passkey
	saving := &harnessSaving{save: HarnessSaveApprovals, needed: func(*MemberHarnessConfigRead) bool { return false }}
	if _, err := store.Update(ctx, args.of(saving), safetyMarkChange(mark, component.settings.AutoMarkMaxCount)); err != nil {
		return err
	}
	if mark.RunId != nil {
		// at once where this device runs it; another learns of it as it reads the mark
		if err := component.Limits().Flag(context.WithoutCancel(ctx), *mark.RunId); err != nil && component.log.V(1).Enabled() {
			component.log.Infof("[safety]run %s is not one of this device: %s", *mark.RunId, err)
		}
	}
	return nil
}

// The member's marks by the act, for the history: empty where they don't read.
func (self *Sidecar) safetyMarkMillis(ctx context.Context) map[Id]int64 {
	approvalIdMillis := map[Id]int64{}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return approvalIdMillis
	}
	config, err := store.Read(ctx)
	if err != nil {
		return approvalIdMillis
	}
	marks, err := readSafetyMarks(config)
	if err != nil {
		return approvalIdMillis
	}
	for _, mark := range marks {
		approvalIdMillis[mark.ApprovalId] = mark.TimeMillis
	}
	return approvalIdMillis
}
