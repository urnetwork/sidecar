//go:build !sidecar_http && !ios_extension

// The admins' switch for approving with a computer's own unlock (§8.5, §16.6; owner decisions 1151, 1209). It is on in a network
// that says nothing of it, and its answer lives in the access policy, so that it is signed, logged and read like the
// rest of it:
//
//	key       evidenceUnlock, a top-level true or false of the document, true where it is left out. false refuses every
//	          unlock, whatever a list of evidence names. It is a key of its own, not a list without unlock, since a
//	          document that writes evidenceDefault also stops automatic approvals (compileRows' approvalPolicyKnown),
//	          which nobody who turns this off has asked for
//	lists     a network that already names its kinds of proof keeps them. Its evidenceDefault without unlock reads as
//	          off, and turning the switch on is the admin's own word that adds unlock to it. A requests rule that names
//	          a list of its own is never edited: where that leaves unlock out, the state says which rule it is
//	edit      SetAclUnlock changes the key and evidenceDefault in the document's source and leaves every other byte
//	          as written. The plan refuses an edit that changed anything else a reader parses
//	save      through the policy's own plan and save (PlanAclSave, AclSave), by whoever may save the policy, against the
//	          digest of the plan the person confirmed. The document's names resolve as its own head has them, so no
//	          directory is asked again
//
// A network with no document has no admin to decide for somebody else, and there this device's own person decides at
// each prompt: it reads as on, and a save is refused with ErrAclUnlockNoPolicy.
//
// The rows do not carry the key. A gate that has the rows alone lets an unlock pass that the document refuses, and the
// computer that asks, which has the document, refuses it (approval_unlock.go's evidence row).
//
// Not on the page Worker's leg nor the forwarding leg, which save no policy. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The document's keys this file edits.
const (
	aclEvidenceUnlockKey  = "evidenceUnlock"
	aclEvidenceDefaultKey = "evidenceDefault"
)

var (
	// A network with no access policy has nowhere to keep the switch.
	ErrAclUnlockNoPolicy = errors.New("this network has no access policy, so nobody's admin decides how a computer's own requests are approved")
	// A source that does not parse, or an edit whose outcome does not.
	ErrAclUnlockEditInvalid = errors.New("the switch for approving with a computer's unlock")
	// An edit that changed more than the switch.
	errAclUnlockOutside = errors.New("the edit of the unlock's switch changed something else in the policy")
)

// What the policy says of approving with a computer's unlock.
type AclUnlockState string

const (
	AclUnlockOn AclUnlockState = "on"
	// The document's default leaves unlock out, and a rule of its own list takes it.
	AclUnlockSome AclUnlockState = "some"
	AclUnlockOff  AclUnlockState = "off"
)

// The switch as one policy has it.
type AclUnlockSwitch struct {
	State AclUnlockState
	// The network has no access policy: always on, and not changed here.
	NoPolicy bool
	// The requests rules whose own list differs from the state: with on, those that leave unlock out; with some, those
	// that take it. By id, sorted. None without a policy.
	Rules []Id
}

// The switch in the policy this device has compiled, nil for none.
func (self *AclLocalPolicy) UnlockSwitch() *AclUnlockSwitch {
	if self == nil {
		return nil
	}
	view := &AclUnlockSwitch{State: AclUnlockOff, NoPolicy: !self.HasDocument}
	if self.unlockDefault {
		view.State = AclUnlockOn
	}
	for _, request := range self.Requests {
		// without a document the only rules are the built-in ones, which nobody can open and change
		if self.HasDocument && request.AdmitsUnlock != self.unlockDefault {
			view.Rules = append(view.Rules, request.RuleId)
		}
	}
	if !self.unlockDefault && len(view.Rules) != 0 {
		view.State = AclUnlockSome
	}
	return view
}

// UnlockSwitch of a parsed document, nil for a network without one, and how many of its requests rules say otherwise.
func (self *AclPolicy) unlockStands() (AclUnlockState, int) {
	if self == nil {
		return AclUnlockOn, 0
	}
	state, rules := AclUnlockOff, 0
	if self.unlockDefault() {
		state = AclUnlockOn
	}
	for i := range self.Requests {
		if evidence := self.Requests[i].Evidence; evidence != nil &&
			(!self.EvidenceUnlockOff && slices.Contains(evidence, AclEvidenceUnlock)) != self.unlockDefault() {
			rules += 1
		}
	}
	if state == AclUnlockOff && rules != 0 {
		state = AclUnlockSome
	}
	return state, rules
}

// source with the switch turned on or off, every byte beside it as written; source as it was where it already says so.
func SetAclUnlock(source []byte, on bool) ([]byte, error) {
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, errors.Join(ErrAclUnlockEditInvalid, err)
	}
	edited := slices.Clone(source)
	if on == policy.EvidenceUnlockOff {
		// off is written, and so is the way back where the key stands; a key that never stood is not added to say on
		if edited, err = aclUnlockEditMember(edited, aclEvidenceUnlockKey, fmt.Appendf(nil, "%t", on)); err != nil {
			return nil, err
		}
	}
	if on && policy.EvidenceDefaultWritten && !slices.Contains(policy.EvidenceDefault, AclEvidenceUnlock) {
		scanner, top, err := newAclHujsonEditScanner(edited, ErrAclUnlockEditInvalid)
		if err != nil {
			return nil, err
		}
		member := top.member(aclEvidenceDefaultKey)
		if member == nil {
			return nil, ErrAclUnlockEditInvalid
		}
		list, err := scanner.array(member.valueStart)
		if err != nil {
			return nil, err
		}
		edited = aclHujsonEditAppend(edited, list, aclHujsonEditString(string(AclEvidenceUnlock)))
	}
	if _, err := ParseAclPolicy(edited); err != nil {
		return nil, errors.Join(ErrAclUnlockEditInvalid, err)
	}
	return edited, nil
}

// source with the top-level key set to value: its value's bytes replaced, or the member added after the last.
func aclUnlockEditMember(source []byte, key string, value []byte) ([]byte, error) {
	_, top, err := newAclHujsonEditScanner(source, ErrAclUnlockEditInvalid)
	if err != nil {
		return nil, err
	}
	if member := top.member(key); member != nil {
		return slices.Concat(source[:member.valueStart], value, source[member.valueEnd:]), nil
	}
	return aclHujsonEditAdd(source, top, aclHujsonEditMemberText(key, value)), nil
}

// Plans turning the switch in head's document as the file header says. The second result says that the document
// already has it so, with nothing to sign.
func PlanAclUnlock(ctx context.Context, head *ConfigHead, state *ConfigState, on bool, now time.Time, repoKeyAt func(generation uint64) *EvsRepoKey) (*AclSavePlan, bool, error) {
	if head == nil || state == nil {
		return nil, false, fmt.Errorf("%w: no head or state", ErrAclCompile)
	}
	document, err := head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, false, err
	}
	if document == nil {
		return nil, false, ErrAclUnlockNoPolicy
	}
	edited, err := SetAclUnlock(document, on)
	if err != nil {
		return nil, false, err
	}
	before, err := ParseAclPolicy(document)
	if err != nil {
		return nil, false, err
	}
	resolve := &protocol.ConfigResolution{}
	if err := aclSaveDecode(head, ConfigHeadResolvePath, resolve); err != nil {
		return nil, false, err
	}
	networks := map[string]Id{}
	for _, row := range resolve.GetNetworks() {
		if id, err := IdFromBytes(row.GetNetworkId()); err == nil {
			networks[row.GetText()] = id
		}
	}
	plan, err := PlanAclSave(ctx, &AclSaveInput{
		Policy: edited, Head: head, State: state, Now: now, RepoKeyAt: repoKeyAt, ResolveScope: state.TeamScope,
		ResolveNetworkLabel: func(text string) (Id, bool) {
			id, ok := networks[text]
			return id, ok
		},
	})
	if err != nil {
		return nil, false, err
	}
	outside := func(policy *AclPolicy) AclPolicy {
		kept := *policy
		kept.EvidenceUnlockOff, kept.EvidenceDefault = false, nil
		return kept
	}
	if !reflect.DeepEqual(outside(before), outside(plan.Policy)) {
		return nil, false, errAclUnlockOutside
	}
	return plan, bytes.Equal(document, edited), nil
}

// The switch as this device's verified policy has it, for anyone in the network to read.
func (self *Sidecar) ApprovalUnlockSwitch() (*AclUnlockSwitch, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrComputePolicyUnread
	}
	view := follower.AclLocal().UnlockSwitch()
	if view == nil {
		return nil, ErrComputePolicyUnread
	}
	return view, nil
}

// The plan that turns the switch, for the person to confirm: its digest goes back with the save. The second result
// says that nothing would change.
func (self *Sidecar) PlanApprovalUnlockSwitch(ctx context.Context, on bool) (*AclSavePlan, bool, error) {
	_, plan, unchanged, err := self.aclUnlockPlanAtRef(ctx, on, true)
	return plan, unchanged, err
}

// Turns the switch as the person confirmed its plan (D-CORE-13): never from MCP, a hook or an unconfirmed call. Answers
// the base's pin, nil where the policy already has it so.
func (self *Sidecar) SaveApprovalUnlockSwitch(ctx context.Context, on bool, digest [32]byte, origin SidecarActOrigin) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	writer, plan, unchanged, err := self.aclUnlockPlanAtRef(ctx, on, false)
	switch {
	case err != nil:
		return nil, err
	case plan.Digest != digest:
		return nil, fmt.Errorf("%w: the policy changed since it was shown. Look at it again", ErrAclSaveUnconfirmed)
	case unchanged:
		return nil, nil
	}
	return AclSave(ctx, writer, plan)
}

// Plans the unlock switch against the access document as it stands now, and says whether that changes nothing.
func (self *Sidecar) aclUnlockPlanAtRef(ctx context.Context, on bool, allowPreviewOnly bool) (*ConfigWriter, *AclSavePlan, bool, error) {
	writer, state, tip, err := self.aclSaveContext(ctx, allowPreviewOnly)
	if err != nil {
		return nil, nil, false, err
	}
	plan, unchanged, err := PlanAclUnlock(ctx, tip.Head, state, on, self.clock.Now(), self.aclRepoKeyAt())
	if err != nil {
		return nil, nil, false, err
	}
	plan.standsAt(writer, tip)
	return writer, plan, unchanged, nil
}
