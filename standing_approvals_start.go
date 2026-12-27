//go:build !ios_extension && !sidecar_http

// The rows of the lasting approvals (standing_approvals_list.go) that a person starts at one computer and that no grant,
// share, schedule or list of its own enforces (owner decision 1472):
//
//	expose          a port of a device, or a subnet behind it, that this network's devices reach   ends by its withdrawal, which
//	                                                                          that device alone signs
//	egress          the way to the internet that a device of the person's was given   goes back to automatic
//	group_address   a mail address whose mail a group reads                   is deleted
//	spending_limit  a higher limit a day or a month for an agent              ends by the cancel: the computer that asked keeps to
//	                                                                          the limit from before
//
// Going back to automatic and deleting an address are acts of their own that ask the person (§5.4). Take back then files that
// request and says so (StandingApprovalTakenBack.AsksId), and this process does the rest once they said yes. Until then it
// stands. A process that ended meanwhile does nothing by itself, and Take back goes on with the same request.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// A port or a subnet that this network's devices reach on a device, or through it.
	StandingApprovalExpose StandingApprovalKind = "expose"
	// The way to the internet that a device was given.
	StandingApprovalEgress StandingApprovalKind = "egress"
	// A mail address whose mail a group reads.
	StandingApprovalGroupAddress StandingApprovalKind = "group_address"
	// A higher spending limit of an agent.
	StandingApprovalSpendingLimit StandingApprovalKind = "spending_limit"
)

// StandingApproval.Period.
const (
	StandingApprovalPeriodDay   = "day"
	StandingApprovalPeriodMonth = "month"
)

// How often a take back that waits for the person looks whether they answered, beside each update of the approvals.
const standingApprovalAnswerWait = 5 * time.Second

// The kind that one of these acts is listed under, false for any other action, a limit for one run and a personal address.
func standingApprovalStartKind(action *protocol.CanonicalAction) (StandingApprovalKind, bool) {
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionExpose:
		return StandingApprovalExpose, true
	case SidecarActionEgressChange:
		return StandingApprovalEgress, true
	case SidecarActionAliasCreate:
		return StandingApprovalGroupAddress, action.GetAliasGroup() != ""
	case SidecarActionComputeBudgetRaise:
		return StandingApprovalSpendingLimit, approvalStartAgent(action) != (Id{}) && standingApprovalPeriod(action.GetBudget().GetPeriod()) != ""
	}
	return "", false
}

func standingApprovalPeriod(period uint32) string {
	return map[uint32]string{approvalComputeBudgetPeriodDay: StandingApprovalPeriodDay, approvalComputeBudgetPeriodMonth: StandingApprovalPeriodMonth}[period]
}

// What a fact's own store names it by: the approval for an exposed port, whose rules carry it, and for a limit; the device
// for its way out; the address.
func standingApprovalStartKey(kind StandingApprovalKind, request *StoredApprovalRequest) string {
	action := request.Action.Action
	switch kind {
	case StandingApprovalEgress:
		return hex.EncodeToString(action.GetSubject())
	case StandingApprovalGroupAddress:
		return action.GetAlias()
	}
	return request.ApprovalId().String()
}

// Fills in what such a request says it is for.
func standingApprovalDescribeStart(approval *StandingApproval, fact *standingApprovalFact) {
	action := fact.request.Action.Action
	switch fact.kind {
	case StandingApprovalExpose:
		approval.Name = standingApprovalExposed(action.GetTargetPort(), action.GetCidrs())
		if targetId, err := IdFromBytes(action.GetTargetSidecarId()); err == nil {
			approval.SidecarId = targetId
		}
	case StandingApprovalEgress:
		approval.EgressMode = standingApprovalEgressMode(bridge.BridgeEgressMode(action.GetEgressMode()))
		if subjectId, err := IdFromBytes(action.GetSubject()); err == nil {
			approval.SidecarId = subjectId
		}
	case StandingApprovalGroupAddress:
		approval.Name = action.GetAlias()
	case StandingApprovalSpendingLimit:
		agentId := approvalStartAgent(action)
		approval.ForAgentId, approval.Period = &agentId, standingApprovalPeriod(action.GetBudget().GetPeriod())
		approval.Name = approvalComputeUsd(action.GetBudget().GetAmount())
	}
}

// "8080", "192.0.2.0/24", "8080, 192.0.2.0/24".
func standingApprovalExposed(port uint32, cidrs []string) string {
	places := []string{}
	if port != 0 {
		places = append(places, strconv.FormatUint(uint64(port), 10))
	}
	return strings.Join(append(places, cidrs...), ", ")
}

// "none" or "exits", empty for the automatic way.
func standingApprovalEgressMode(mode bridge.BridgeEgressMode) string {
	switch mode {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		return "none"
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		return "exits"
	}
	return ""
}

// What the network's log holds of its devices' open ports and ways out, and what this device files of them.
type standingBridge interface {
	standingView(ctx context.Context) (*standingBridgeView, error)
	Close(ctx context.Context, origin *BridgeFileOrigin, id []byte, reset bool) (*BridgeFiling, error)
	SetEgress(ctx context.Context, origin *BridgeFileOrigin, request *BridgeEgressRequest) (*BridgeFiling, error)
}

type standingBridgeView struct {
	selfId Id
	rules  []*BridgeLedgerRule
	egress []*BridgeLedgerEgress
	// whether a device is one of this device's member's
	mine func(sidecarId Id) bool
}

// See standingBridge.
func (self *BridgeFiler) standingView(ctx context.Context) (*standingBridgeView, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	acl, err := view.state.Acl()
	if err != nil {
		return nil, err
	}
	own := acl.sidecarState(view.self)
	if own == nil || !own.valid || !own.hasOwner {
		return nil, ErrStandingApprovalUnread
	}
	return &standingBridgeView{
		selfId: view.self,
		rules:  slices.Concat(view.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_MAP), view.ledger.Rules(bridge.SignedType_SIGNED_BRIDGE_ROUTE)),
		egress: view.ledger.Egress(),
		mine: func(sidecarId Id) bool {
			device := acl.sidecarState(sidecarId)
			return device != nil && device.valid && device.hasOwner && device.owner == own.owner
		},
	}, nil
}

// The rules of view in force that one approval opened, of the member's own devices, by approval.
func (self *standingBridgeView) exposed(nowMs int64) map[Id][]*BridgeLedgerRule {
	approvalIdRules := map[Id][]*BridgeLedgerRule{}
	for _, rule := range self.rules {
		if rule.Active() && rule.ApprovalId != (Id{}) && (rule.Expires == 0 || nowMs < rule.Expires) && self.mine(rule.Owner) {
			approvalIdRules[rule.ApprovalId] = append(approvalIdRules[rule.ApprovalId], rule)
		}
	}
	return approvalIdRules
}

// The ports and subnets that the member's devices let this network reach, a row for each yes. bridge answers what files for
// this device.
func (self *StandingApprovals) exposures(bridgeOf func() (standingBridge, error)) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalExpose},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			filer, err := bridgeOf()
			if err != nil {
				return nil, err
			}
			view, err := filer.standingView(ctx)
			if err != nil {
				return nil, err
			}
			keyFacts := standingFactsByKey(facts, StandingApprovalExpose)
			approvals := []*StandingApproval{}
			for approvalId, rules := range view.exposed(self.clock.Now().UnixMilli()) {
				approval := standingFactsApproval(StandingApprovalExpose, keyFacts[approvalId.String()])
				approval.Id = standingApprovalId(StandingApprovalExpose, approvalId.String())
				approval.SidecarId, approval.ExpiresMs = rules[0].Owner, 0
				// what stands, which may be less than what was asked
				names := []string{}
				for _, rule := range rules {
					if name := standingApprovalRuleName(rule); name != "" && !slices.Contains(names, name) {
						names = append(names, name)
					}
					approval.ExpiresMs = max(approval.ExpiresMs, rule.Expires)
				}
				approval.Name = strings.Join(names, ", ")
				if approval.SidecarId != view.selfId {
					ownerId := approval.SidecarId
					approval.EndsOn = &ownerId
				}
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			filer, err := bridgeOf()
			if err != nil {
				return standingApprovalEnded, err
			}
			view, err := filer.standingView(ctx)
			if err != nil {
				return standingApprovalEnded, err
			}
			_, name, _ := strings.Cut(approval.Id, ":")
			approvalId, err := ParseId(name)
			if err != nil {
				return standingApprovalEnded, ErrStandingApprovalGone
			}
			origin := &BridgeFileOrigin{Act: SidecarActConfirmed, Check: check}
			for _, rule := range view.exposed(self.clock.Now().UnixMilli())[approvalId] {
				if _, err := filer.Close(ctx, origin, rule.RuleId, false); err != nil {
					return standingApprovalEnded, err
				}
			}
			return standingApprovalEnded, nil
		},
	}
}

// What a rule opens.
func standingApprovalRuleName(rule *BridgeLedgerRule) string {
	if rule.Map != nil {
		return standingApprovalExposed(rule.Map.GetTargetPort(), nil)
	}
	cidrs := []string{}
	for _, prefix := range rule.Route.GetPrefixes() {
		address := [4]byte{}
		binary.BigEndian.PutUint32(address[:], prefix.GetAddress())
		cidrs = append(cidrs, netip.PrefixFrom(netip.AddrFrom4(address), int(prefix.GetLength())).String())
	}
	return standingApprovalExposed(0, cidrs)
}

// The ways to the internet that the member's devices were given with a yes on record, while they still have them.
func (self *StandingApprovals) egresses(bridgeOf func() (standingBridge, error)) *standingApprovalSource {
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalEgress},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			keyFacts := standingFactsByKey(facts, StandingApprovalEgress)
			if len(keyFacts) == 0 {
				return nil, nil
			}
			filer, err := bridgeOf()
			if err != nil {
				return nil, err
			}
			view, err := filer.standingView(ctx)
			if err != nil {
				return nil, err
			}
			approvals := []*StandingApproval{}
			for _, spec := range view.egress {
				key := hex.EncodeToString(spec.Subject.Bytes())
				mode := standingApprovalEgressMode(spec.Mode)
				named := keyFacts[key]
				// the newest yes that was used has to be the one in force: an admin's own choice since then isn't listed
				if used := slices.IndexFunc(named, func(fact *standingApprovalFact) bool { return fact.usedMs != 0 }); 0 <= used {
					named = named[used:]
				} else {
					continue
				}
				if mode == "" || !view.mine(spec.Subject) || standingApprovalEgressMode(bridge.BridgeEgressMode(named[0].request.Action.Action.GetEgressMode())) != mode {
					continue
				}
				approval := standingFactsApproval(StandingApprovalEgress, named)
				approval.Id = standingApprovalId(StandingApprovalEgress, key)
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			filer, err := bridgeOf()
			if err != nil {
				return standingApprovalEnded, err
			}
			_, err = filer.SetEgress(ctx, &BridgeFileOrigin{Act: SidecarActConfirmed, Check: check},
				&BridgeEgressRequest{Subject: approval.SidecarId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO})
			return standingApprovalEnded, err
		},
	}
}

// The person's mail as this list asks it.
type standingMail interface {
	Aliases(ctx context.Context) ([]*MailAddressLookup, error)
	DeleteGroupAddress(ctx context.Context, localPart string, expectedGroupRepoId Id, action MailConfigActionArgs) error
}

// The group addresses on record as approved that still take mail for a group. Without one on record nothing is read, so a
// device without mail has none, and not an unread kind.
func standingGroupAddresses(mailOf func() (standingMail, error)) *standingApprovalSource {
	lookup := func(ctx context.Context, name string) (*MailAddressLookup, standingMail, error) {
		mail, err := mailOf()
		if err != nil {
			return nil, nil, err
		}
		addresses, err := mail.Aliases(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, address := range addresses {
			local, _, _ := strings.Cut(address.Address, "@")
			if address.Known && address.Kind == protocol.MailAddressKind_MAIL_ADDRESS_GROUP && local == name {
				return address, mail, nil
			}
		}
		return nil, mail, nil
	}
	return &standingApprovalSource{
		kinds: []StandingApprovalKind{StandingApprovalGroupAddress},
		read: func(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
			approvals := []*StandingApproval{}
			for name, named := range standingFactsByKey(facts, StandingApprovalGroupAddress) {
				if !slices.ContainsFunc(named, func(fact *standingApprovalFact) bool { return fact.usedMs != 0 && fact.stands() }) {
					continue
				}
				address, _, err := lookup(ctx, name)
				if err != nil {
					return nil, err
				}
				if address == nil {
					continue
				}
				approval := standingFactsApproval(StandingApprovalGroupAddress, named)
				approval.Id, approval.Name = standingApprovalId(StandingApprovalGroupAddress, name), address.Address
				approvals = append(approvals, approval)
			}
			return approvals, nil
		},
		end: func(ctx context.Context, approval *StandingApproval, check SidecarPresenceCheck) (standingApprovalEnd, error) {
			_, name, _ := strings.Cut(approval.Id, ":")
			address, mail, err := lookup(ctx, name)
			if err != nil {
				return standingApprovalEnded, err
			}
			if address == nil {
				return standingApprovalEnded, ErrStandingApprovalGone
			}
			return standingApprovalEnded, mail.DeleteGroupAddress(ctx, name, address.MailboxRepoId, MailConfigActionArgs{})
		},
	}
}

// The higher limits a day or a month that the broker took and that aren't over. The log says so on every device: the use
// carries the broker's answer. The cancel is the end (computeBudgetRaisesOf).
func (self *StandingApprovals) limits(ctx context.Context, facts []*standingApprovalFact) ([]*StandingApproval, error) {
	nowMs := self.clock.Now().UnixMilli()
	approvals := []*StandingApproval{}
	for _, fact := range facts {
		if fact.kind != StandingApprovalSpendingLimit || !fact.stands() || len(fact.usedRef) == 0 {
			continue
		}
		budget := fact.request.Action.Action.GetBudget()
		answer, err := ParseComputeBudgetRaiseReference(fact.usedRef)
		if err != nil || answer.GetDeviceOnly() || !bytes.Equal(answer.GetApprovalId(), fact.approvalId().Bytes()) ||
			!bytes.Equal(answer.GetSubjectId(), budget.GetAgentId()) || answer.GetPeriod() != budget.GetPeriod() || answer.GetExpireMs() <= nowMs {
			continue
		}
		approval := fact.approval(standingApprovalId(fact.kind, fact.key))
		approval.ExpiresMs = answer.GetExpireMs()
		approvals = append(approvals, approval)
	}
	return approvals, nil
}

// Adds the four kinds over this Sidecar's own bridge, mail and record.
func (self *Sidecar) addStandingStarts(approvals *StandingApprovals) {
	bridgeOf := func() (standingBridge, error) {
		filer, err := self.NetworkShares()
		if err != nil {
			return nil, err
		}
		return filer, nil
	}
	approvals.sources = append(approvals.sources, approvals.exposures(bridgeOf), approvals.egresses(bridgeOf),
		standingGroupAddresses(func() (standingMail, error) {
			mail, err := self.Mail()
			if err != nil {
				return nil, err
			}
			return mail, nil
		}),
		&standingApprovalSource{kinds: []StandingApprovalKind{StandingApprovalSpendingLimit}, read: approvals.limits})
	approvals.whenApproved = self.finishStandingEnd
}

// Runs again once the person said yes to approvalId, in this process and once: what a take back waits for.
func (self *Sidecar) finishStandingEnd(approvalId Id, again func(ctx context.Context) error) {
	if _, waits := self.standingEnds.LoadOrStore(approvalId, true); waits {
		return
	}
	gate, err := self.ApprovalGate()
	if err != nil {
		self.standingEnds.Delete(approvalId)
		return
	}
	updates := make(chan struct{}, 1)
	remove := gate.Inbox().AddUpdateCallback(func(Id) {
		select {
		case updates <- struct{}{}:
		default:
		}
	})
	go func() {
		defer self.standingEnds.Delete(approvalId)
		defer remove()
		for {
			status, err := self.ApprovalStatus(self.ctx, approvalId)
			if err == nil && status.State == ApprovalStatusApproved {
				if err := again(self.ctx); err != nil && self.ctx.Err() == nil {
					self.log.Warningf("[approval]what was taken back with approval %s still stands: %s", approvalId, err)
				}
				return
			}
			if err == nil && status.State != ApprovalStatusPending || errors.Is(err, ErrApprovalUnknown) {
				return
			}
			select {
			case <-self.ctx.Done():
				return
			case <-updates:
			case <-self.settings.ClockOrReal().After(standingApprovalAnswerWait):
			}
		}
	}()
}

// The request that an end waits on, nil for any other error.
func standingApprovalAsks(err error) *Id {
	pending := &ApprovalPendingError{}
	if !errors.As(err, &pending) {
		return nil
	}
	return &pending.ApprovalId
}
