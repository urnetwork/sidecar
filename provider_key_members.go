//go:build !ios_extension && !sidecar_http

// "Members' own keys" (DESIGN-THIRD-PASS §56.9, Q-OWN-2): whether a network's rules let its members use provider keys of
// their own, and the one switch an administrator has for it on a Team's page.
//
//	off  puts AclComputeNoProviderKeys into the network's list of providers (compute.providers, §16.4), beside `*` or
//	     beside the names that stand there. Nothing else of the list changes, so a provider that joins the catalog
//	     later is no less allowed than before, and on finds the list as it was
//	on   takes it out. A list that then names no provider's keys gets all of them, since on has to mean that members
//	     may use them
//
// It is read from the rules every device verifies, so a member's device can say why their key isn't used. It says
// nothing of who has a key, which an administrator never learns.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Which of their own keys the members of a network may use.
const (
	// Every provider's, and any address.
	MemberProviderKeysAll = "all"
	// Some, by the names in the network's list.
	MemberProviderKeysSome = "some"
	MemberProviderKeysNone = "none"
)

// Why this device can't change it.
const (
	// The person is no Owner, Admin or Network admin, or the device can't answer for them.
	MemberProviderKeysNotRole = "role"
	// It doesn't write the network's rules; another device of an administrator does.
	MemberProviderKeysNotDevice = "device"
)

// What a network's rules say of its members' own provider keys.
type MemberProviderKeys struct {
	Allowed string `json:"allowed"`
	// "" where this device can change it.
	Reason string `json:"reason,omitempty"`
}

// The change was refused before anything was written: the caller is no confirmed act of an administrator's device.
var ErrMemberProviderKeysRefused = errors.New("only an Owner, an Admin or a Network admin can change this, on a device of their own that writes the network's rules")

// Which provider keys a list of providers admits.
func memberProviderKeysOf(providers []string) string {
	admitted := 0
	for _, definition := range providerKeyDefinitions {
		if computeProvidersRefusal(providers, definition.RuleSlug()) == "" {
			admitted += 1
		}
	}
	switch admitted {
	case 0:
		return MemberProviderKeysNone
	case len(providerKeyDefinitions):
		return MemberProviderKeysAll
	}
	return MemberProviderKeysSome
}

// What the network's rules say now. ErrComputePolicyUnread while this device has read none, and ErrAuthFeatureOff in a
// network that takes no rules for compute, where nobody could write one.
func (self *Sidecar) MemberProviderKeys() (*MemberProviderKeys, error) {
	view, err := self.ComputePolicy()
	if err != nil {
		return nil, err
	}
	if !view.FeatureOn() {
		return nil, ErrAuthFeatureOff
	}
	members := &MemberProviderKeys{Allowed: memberProviderKeysOf(view.NetworkModels().Providers)}
	authority, ok := self.authority().(*ConfigAuthority)
	switch {
	case !self.mayAnswerOverrun():
		members.Reason = MemberProviderKeysNotRole
	case !ok || authority.client.aclPolicyWriter() == nil:
		members.Reason = MemberProviderKeysNotDevice
	}
	return members, nil
}

// Lets the members use provider keys of their own, or doesn't: a confirmed act of the person's, saved into the
// network's signed rules at the newest head. Nothing is written where the rules say so already. In a browser, where a page
// could say that they confirmed it, their presence key confirms it for the Team that the key origin's sheet names, right
// before the save (owner decision 1554).
func (self *Sidecar) SetMemberProviderKeys(ctx context.Context, allowed bool, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrMemberProviderKeysRefused
	}
	actor, err := self.memberProviderKeysActor(ctx)
	if err != nil {
		return err
	}
	if self.asksInBrowser() {
		if stands, err := actor.memberProviderKeysStand(allowed); err != nil || stands {
			return err
		}
	}
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamOwnKeys, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		if allowed {
			facts.part(HarnessSaveWordOwnKeysOn, "the members may use provider keys of their own")
		} else {
			facts.part(HarnessSaveWordOwnKeysOff, "the members use no provider keys of their own")
		}
		self.networkFact(facts)
	}), content: fmt.Appendf(nil, "%t %d %x", allowed, actor.tip.Version, actor.tip.Chain)})
	if err != nil {
		return err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, actor.state.NetworkId()); err != nil {
			return err
		}
		// the person took their time: they confirmed one change to the rules as they were, and may hold another role now
		confirmed := actor.tip
		if actor, err = self.memberProviderKeysActor(ctx); err != nil {
			return err
		}
		if actor.tip.Version != confirmed.Version || actor.tip.Chain != confirmed.Chain {
			return ErrAclSaveUnconfirmed
		}
	}
	return actor.setMemberProviderKeys(ctx, allowed)
}

// The writer of the switch at the newest head. ErrMemberProviderKeysRefused where this person or device can't change it.
func (self *Sidecar) memberProviderKeysActor(ctx context.Context) (*computeNetworkDisclosureActor, error) {
	if !self.mayAnswerOverrun() {
		return nil, ErrMemberProviderKeysRefused
	}
	writer, state, tip, err := self.aclSaveContext(ctx, false)
	if errors.Is(err, ErrConfigWriterNotWriter) {
		return nil, ErrMemberProviderKeysRefused
	}
	if err != nil {
		return nil, err
	}
	return &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: self.clock.Now(), repoKeyAt: self.aclRepoKeyAt()}, nil
}

// Whether the rules at the actor's head say so already, so that nobody is asked for nothing. They are where saveChecked
// edits them: in the document, else in the record of a network that wrote none.
func (self *computeNetworkDisclosureActor) memberProviderKeysStand(allowed bool) (bool, error) {
	source, err := self.tip.Head.ReadFile(ConfigHeadPolicyPath)
	if err == nil && source == nil {
		source, err = self.tip.Head.ReadFile(ConfigHeadComputePath)
	}
	if err != nil {
		return false, err
	}
	edited, err := editMemberProviderKeys(source, allowed)
	return err == nil && bytes.Equal(edited, source), err
}

// The save holds every other row of the policy to what it was.
func (self *computeNetworkDisclosureActor) setMemberProviderKeys(ctx context.Context, allowed bool) error {
	_, err := self.saveChecked(ctx, func(source []byte) ([]byte, error) {
		edited, err := editMemberProviderKeys(source, allowed)
		if err == nil && bytes.Equal(edited, source) {
			err = errMemberProviderKeysStand
		}
		return edited, err
	}, func(before, after *protocol.AclRows) bool {
		if want := memberProvidersEdited(before.GetComputeRows().GetProviders(), allowed); !slices.Equal(aclSortedStrings(want), after.GetComputeRows().GetProviders()) {
			return false
		}
		return computeNetworkDisclosureRowsCompare(before, after, func(rows *protocol.AclRows) {
			if rows.GetComputeRows() != nil {
				rows.ComputeRows.Providers = nil
			}
		})
	})
	if errors.Is(err, errMemberProviderKeysStand) {
		return nil
	}
	return err
}

// The rules say already what was asked.
var errMemberProviderKeysStand = errors.New("the network's rules stand")

// A list of providers after the switch, nil read as every one.
func memberProvidersEdited(providers []string, allowed bool) []string {
	if len(providers) == 0 {
		providers = []string{computeEveryProvider}
	}
	edited := slices.DeleteFunc(slices.Clone(providers), func(name string) bool { return name == AclComputeNoProviderKeys })
	if !allowed {
		return append(edited, AclComputeNoProviderKeys)
	}
	if memberProviderKeysOf(edited) == MemberProviderKeysNone {
		for _, definition := range providerKeyDefinitions {
			edited = append(edited, definition.RuleSlug())
		}
	}
	return edited
}

// source, a document's or a block-alone record's, with the switch set, every other byte as written; source itself where
// it says so already. An empty source is a network that wrote no rules.
func editMemberProviderKeys(source []byte, allowed bool) ([]byte, error) {
	document := source
	if len(bytes.TrimSpace(document)) == 0 {
		document = []byte("{}")
	}
	policy, err := ParseAclPolicy(document)
	if err != nil {
		return nil, err
	}
	providers := []string{computeEveryProvider}
	if policy.Compute != nil && policy.Compute.Providers != nil {
		providers = policy.Compute.Providers
	}
	if forbidden := slices.Contains(providers, AclComputeNoProviderKeys); forbidden != allowed && (!allowed || memberProviderKeysOf(providers) != MemberProviderKeysNone) {
		return source, nil
	}
	scanner, top, err := newAclHujsonEditScanner(document, ErrAclComputeEditInvalid)
	if err != nil {
		return nil, err
	}
	edited := memberProvidersEdited(providers, allowed)
	value, err := json.Marshal(edited)
	if err != nil {
		return nil, err
	}
	entry := aclHujsonEditMemberText("providers", value)
	computeMember := top.member("compute")
	if computeMember == nil {
		return aclComputeEditParsed(aclHujsonEditAdd(document, top, aclHujsonEditMemberText("compute", slices.Concat([]byte("{"), entry, []byte("}")))))
	}
	compute, err := scanner.object(computeMember.valueStart)
	if err != nil {
		return nil, err
	}
	member := compute.member("providers")
	if member == nil {
		return aclComputeEditParsed(aclHujsonEditAdd(document, compute, entry))
	}
	// one name at a time, each at the list's end or from where it stands, so what a person wrote beside the others stays
	for _, name := range providers {
		if slices.Contains(edited, name) {
			continue
		}
		if document, err = editMemberProvidersName(document, name, false); err != nil {
			return nil, err
		}
	}
	for _, name := range edited {
		if slices.Contains(providers, name) {
			continue
		}
		if document, err = editMemberProvidersName(document, name, true); err != nil {
			return nil, err
		}
	}
	return aclComputeEditParsed(document)
}

// document with name put at the end of its list of providers, or taken out of it.
func editMemberProvidersName(document []byte, name string, put bool) ([]byte, error) {
	scanner, top, err := newAclHujsonEditScanner(document, ErrAclComputeEditInvalid)
	if err != nil {
		return nil, err
	}
	compute, err := scanner.object(top.member("compute").valueStart)
	if err != nil {
		return nil, err
	}
	list, err := scanner.array(compute.member("providers").valueStart)
	if err != nil {
		return nil, err
	}
	if put {
		return aclHujsonEditAppend(document, list, aclHujsonEditString(name)), nil
	}
	index := slices.IndexFunc(list.elements, func(element aclHujsonEditElement) bool {
		written := ""
		return json.Unmarshal(document[element.start:element.end], &written) == nil && written == name
	})
	if index < 0 {
		return nil, ErrAclComputeEditInvalid
	}
	return aclHujsonEditRemoveElement(document, list, index), nil
}
