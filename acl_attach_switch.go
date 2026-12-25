//go:build !ios_extension && !sidecar_http

// The Rules page's switch for people's own Bot sessions (DESIGN-COMPUTE §7.10; DESIGN-UI TM7; owner decision 1144):
// "People can open their own Bot sessions on their other devices and cloud computers."
//
//	on            the policy lets every member: an attach grant with autogroup:member in its src
//	some          it lets only those that narrower attach grants name
//	off           it holds no attach grant
//	enclaves_off  the network hasn't turned the enclaves feature on, so no policy may name attach
//
// A network with no policy is on by the implicit owners rule, and has no switch: a first document would end the
// implicit one's other rules. Turning it on adds the starting document's grant and leaves narrower ones as they are;
// turning it off takes out every attach grant. Each is an in-place edit of the document in force (acl_hujson_edit.go) that
// may change nothing else, planned and saved as `ur acl push` plans and saves one, by who may save a policy.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	AclAttachOn          = "on"
	AclAttachSome        = "some"
	AclAttachOff         = "off"
	AclAttachEnclavesOff = "enclaves_off"
)

var (
	// The network holds no document, so nothing of it is switched.
	ErrAclAttachNoDocument = errors.New("acl attach: the network has no access policy to change")
	// The enclaves feature is off, so the policy may not name attach.
	ErrAclAttachEnclavesOff = errors.New("acl attach: the enclaves feature is off")
	// The document doesn't take the change in place.
	ErrAclAttachDocument = errors.New("acl attach: the policy doesn't take this change in place")
)

// The grant that lets every member, as the starting document writes it.
const aclAttachGrant = `{ "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"] }`

// What turning the switch changes.
type AclAttachPlan struct {
	From string
	To   string
	// The grants the save adds and takes out, as the document writes them.
	Added   []string
	Removed []string
	// The save's own plan, its digest what the save takes; nil where the switch already stands so.
	Save *AclSavePlan
}

// Whether the grant allows attaching.
func aclAttachGrantIs(grant *AclGrant) bool {
	return slices.Contains(grant.Allow, protocol.AclAction_ACL_ACTION_ATTACH)
}

// Where the switch stands. policy is the network's own document, nil where it holds none.
func aclAttachState(policy *AclPolicy, enclaves bool) string {
	if !enclaves {
		return AclAttachEnclavesOff
	}
	if policy == nil {
		return AclAttachOn
	}
	everyone := AclSelector{Kind: AclSelectorAutogroup, Autogroup: protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER}
	state := AclAttachOff
	for i := range policy.Grants {
		if grant := &policy.Grants[i]; aclAttachGrantIs(grant) {
			if slices.Contains(grant.Src, everyone) {
				return AclAttachOn
			}
			state = AclAttachSome
		}
	}
	return state
}

// source with the switch on or off, and what that changed: source itself where it already stands so.
func aclAttachDocument(source []byte, on bool) ([]byte, *AclAttachPlan, error) {
	before, err := ParseAclPolicy(source)
	if err != nil {
		return nil, nil, errors.Join(ErrAclAttachDocument, err)
	}
	change := &AclAttachPlan{From: aclAttachState(before, true), To: AclAttachOff}
	edited := source
	if on {
		change.To = AclAttachOn
		if change.From == AclAttachOn {
			return source, change, nil
		}
		if edited, err = listenersRuleDocument(source, []byte(aclAttachGrant)); err != nil {
			return nil, nil, errors.Join(ErrAclAttachDocument, err)
		}
		change.Added = []string{aclAttachGrant}
	} else {
		for i := len(before.Grants) - 1; 0 <= i; i -= 1 {
			if !aclAttachGrantIs(&before.Grants[i]) {
				continue
			}
			scanner, top, err := newAclHujsonEditScanner(edited, ErrAclAttachDocument)
			if err != nil {
				return nil, nil, err
			}
			member := top.member("grants")
			if member == nil {
				return nil, nil, ErrAclAttachDocument
			}
			grants, err := scanner.array(member.valueStart)
			if err != nil {
				return nil, nil, err
			}
			if len(grants.elements) <= i {
				return nil, nil, ErrAclAttachDocument
			}
			change.Removed = append(change.Removed, string(edited[grants.elements[i].start:grants.elements[i].end]))
			edited = aclHujsonEditRemoveElement(edited, grants, i)
		}
		slices.Reverse(change.Removed)
	}
	after, err := ParseAclPolicy(edited)
	if err != nil {
		return nil, nil, errors.Join(ErrAclAttachDocument, err)
	}
	if err := aclAttachOnlyChange(before, after); err != nil {
		return nil, nil, err
	}
	if state := aclAttachState(after, true); state != change.To {
		return nil, nil, fmt.Errorf("%w: the switch would stand at %s", ErrAclAttachDocument, state)
	}
	return edited, change, nil
}

// Refuses a change to any other rule.
func aclAttachOnlyChange(before *AclPolicy, after *AclPolicy) error {
	others := func(policy *AclPolicy) ([][sha256.Size]byte, error) {
		keys, err := AclPolicyRuleKeys(policy)
		if err != nil {
			return nil, err
		}
		sums := [][sha256.Size]byte{}
		for i, key := range keys {
			if len(policy.Grants) <= i || !aclAttachGrantIs(&policy.Grants[i]) {
				sums = append(sums, key.CanonicalSha256)
			}
		}
		return sums, nil
	}
	held, err := others(before)
	if err != nil {
		return err
	}
	kept, err := others(after)
	if err != nil {
		return err
	}
	if !slices.Equal(held, kept) {
		return fmt.Errorf("%w: it would change another rule", ErrAclAttachDocument)
	}
	return nil
}

// Plans the switch's change on the policy in force, for a person to confirm. Reading only.
func (self *Sidecar) PlanAclAttach(ctx context.Context, on bool) (*AclAttachPlan, error) {
	_, change, err := self.aclAttachPlan(ctx, on, true)
	return change, err
}

// Works out the access document with attaching switched on or off and the save it would take; no writer when nothing changes.
func (self *Sidecar) aclAttachPlan(ctx context.Context, on bool, allowPreviewOnly bool) (*ConfigWriter, *AclAttachPlan, error) {
	_, state, tip, err := self.aclSaveContext(ctx, allowPreviewOnly)
	if err != nil {
		return nil, nil, err
	}
	if !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, nil, ErrAclAttachEnclavesOff
	}
	source := tip.Head.File(ConfigHeadPolicyPath)
	if source == nil {
		return nil, nil, ErrAclAttachNoDocument
	}
	document, change, err := aclAttachDocument(source, on)
	if err != nil || change.From == change.To {
		return nil, change, err
	}
	writer, plan, err := self.aclPlanAtRef(ctx, document, &AclWriterSubjects{Held: true}, allowPreviewOnly)
	if err != nil {
		return nil, nil, err
	}
	// somebody's save between the two reads: planning document over it would undo their change
	if !bytes.Equal(plan.BaseHead.File(ConfigHeadPolicyPath), source) {
		return nil, nil, ErrAclSaveStale
	}
	change.Save = plan
	return writer, change, nil
}

// Turns the switch as the person confirmed its plan (SaveAclPolicy): only while digest is that of the plan made now.
func (self *Sidecar) SaveAclAttach(ctx context.Context, on bool, digest [sha256.Size]byte, origin SidecarActOrigin) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	return self.aclSaveAsked(ctx, HarnessSaveAccessRules, func() (*ConfigWriter, *AclSavePlan, error) {
		writer, change, err := self.aclAttachPlan(ctx, on, false)
		if err != nil {
			return nil, nil, err
		}
		if change.Save == nil || change.Save.Digest != digest {
			return nil, nil, fmt.Errorf("%w: the policy changed, or the switch stands so already", ErrAclSaveUnconfirmed)
		}
		return writer, change.Save, nil
	})
}
