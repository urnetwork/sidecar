//go:build !ios_extension && !sidecar_http

// TM7's check, "can this role reach that endpoint?" (DESIGN-UI TM7; DESIGN §8.6, §8.10): one asker, a role or a device,
// against one port of one device, judged by the engine that device admits a flow by, over the rows in force here.
//
//	allowed  with the rule: its place in the document, or an activated grant's id
//	denied   with why: no rule names the asker, an end that may not be used, or only a person's own devices, on a
//	         device of somebody in the role
//	unknown  with why: no policy held, a newer policy than this release reads, a forked log, a sealed grant this device
//	         cannot open that may let the asker in, or a rule for shared services alone, which opens the port only
//	         while that device shares a service on it
//
// Unknown is never drawn as denied. A role is judged by a made-up holder that holds nothing else (TeamAccessView.probe),
// so the answer says nothing of a person's other roles or of a grant to one device. A question that is malformed is
// ErrTeamAccessQuestion.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A question naming no role or device this state holds, both askers or neither, or no port.
var ErrTeamAccessQuestion = errors.New("team access: not a question this policy can answer")

const (
	TeamAccessAllowed = "allowed"
	TeamAccessDenied  = "denied"
	TeamAccessUnknown = "unknown"
)

// Why, beside AclReason's names for an end that is refused (unadmitted, revoked, expired, parked, suspended).
const (
	TeamAccessReasonRule       = "rule"
	TeamAccessReasonNoRule     = "no_rule"
	TeamAccessReasonOwnDevices = "own_devices"
	TeamAccessReasonShared     = "shared_services"
	TeamAccessReasonSealed     = "sealed_grant"
	TeamAccessReasonNotHeld    = "not_held"
	TeamAccessReasonUpgrade    = "upgrade_required"
	TeamAccessReasonForked     = "forked"
)

// One question: Role or SidecarId asks for the port on Host.
type TeamAccessQuestion struct {
	// A TeamAccessRole's key; empty for a device.
	Role      string `json:"role,omitempty"`
	SidecarId *Id    `json:"sidecar_id,omitempty"`
	Host      Id     `json:"host"`
	// tcp or udp.
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// One answer.
type TeamAccessAnswer struct {
	Answer string `json:"answer"`
	Reason string `json:"reason"`
	// Whether Reason is about the host rather than the asker.
	Host bool `json:"host,omitempty"`
	// The document's rule Reason stands on, nil for none.
	Rule *TeamAccessRule `json:"rule,omitempty"`
	// An activated grant's id in hex, where one and no rule of the document is what Reason stands on.
	GrantId string `json:"grant_id,omitempty"`
	// What the answer is as of; 0 with no policy held.
	N      uint64 `json:"n,omitempty"`
	TimeMs int64  `json:"time_ms,omitempty"`
}

// The question's answer at this view's state.
func (self *TeamAccessView) Check(question *TeamAccessQuestion) (*TeamAccessAnswer, error) {
	if question == nil || (question.Role == "") == (question.SidecarId == nil) || question.Port < 1 || 65535 < question.Port {
		return nil, ErrTeamAccessQuestion
	}
	var ipProtocol uint32
	switch question.Protocol {
	case "tcp":
		ipProtocol = aclIpProtocolTcp
	case "udp":
		ipProtocol = aclIpProtocolUdp
	default:
		return nil, fmt.Errorf("%w: neither tcp nor udp", ErrTeamAccessQuestion)
	}
	var asker AclSubject
	if question.SidecarId != nil {
		if *question.SidecarId == question.Host || self.source.State.sidecars[*question.SidecarId] == nil {
			return nil, fmt.Errorf("%w: no such device asks", ErrTeamAccessQuestion)
		}
		asker = AclSidecarSubject(*question.SidecarId)
	} else {
		holder, found := self.holders[question.Role]
		if !found {
			return nil, fmt.Errorf("%w: no such role", ErrTeamAccessQuestion)
		}
		asker = holder
	}
	if self.source.State.sidecars[question.Host] == nil {
		return nil, fmt.Errorf("%w: no such host", ErrTeamAccessQuestion)
	}
	host := AclSidecarSubject(question.Host)
	port := uint32(question.Port)

	answer := &TeamAccessAnswer{Answer: TeamAccessDenied, Reason: TeamAccessReasonNoRule, N: self.source.State.Pin().GetVersion(),
		TimeMs: self.source.State.TimeMs()}
	askerResolved, hostResolved := self.probed.resolve(&asker, self.nowMs), self.probed.resolve(&host, self.nowMs)
	if askerResolved.deny != 0 {
		answer.Reason = askerResolved.deny.String()
		return answer, nil
	}
	if hostResolved.deny != 0 {
		answer.Reason, answer.Host = hostResolved.deny.String(), true
		return answer, nil
	}

	engine := NewAclEngine(question.Host, nil, nil, &AclEngineSettings{ClockSkew: 0})
	details := newAclStateGrantDetails(self.source.State, self.source.Head, self.source.RepoKeyAt)
	if err := engine.InstallWithGrants(self.probed, self.compiler.local, details); err != nil {
		return nil, err
	}
	installed := engine.installed.Load()
	if decision := engine.AllowInbound(&AclInbound{Source: asker, IpProtocol: ipProtocol, Port: port}, self.source.Now); decision.Allowed {
		answer.Answer, answer.Reason = TeamAccessAllowed, TeamAccessReasonRule
		self.standOn(answer, decision.Rule)
		return answer, nil
	}
	if grantId, _ := (&aclTestRun{nowMs: self.nowMs}).unreadDialGrant(engine, asker, question.Host); grantId != nil {
		answer.Answer, answer.Reason, answer.GrantId = TeamAccessUnknown, TeamAccessReasonSealed, hex.EncodeToString(grantId)
		return answer, nil
	}
	for _, reach := range self.probed.ListenerReach(asker, host, self.source.Now) {
		// a grant's sealed ports are the host's own to open, so one that names any may take this one
		if len(reach.GrantId) != 0 && reach.PortsLimited || AclListenerRuleTakesPort(self.compiler.local, reach, ipProtocol, uint16(port), self.nowMs) {
			answer.Answer, answer.Reason = TeamAccessUnknown, TeamAccessReasonShared
			self.standOn(answer, &protocol.AclRule{RuleId: reach.RuleId, SourceRuleId: reach.GrantId})
			return answer, nil
		}
	}
	if question.SidecarId == nil && self.hostIsHolders(question.Role, &hostResolved) {
		for i := range self.probed.rules {
			rule := &self.probed.rules[i]
			if rule.selfTarget && rule.activeAt(self.nowMs) && rule.allows(protocol.AclAction_ACL_ACTION_DIAL) && self.probed.inSrc(&askerResolved, rule) &&
				aclLocalPortsMatch(rule.portsLimited, installed.localRules[rule.index], ipProtocol, port) {
				answer.Reason = TeamAccessReasonOwnDevices
				self.standOn(answer, rule.row)
				return answer, nil
			}
		}
	}
	return answer, nil
}

// Whether the device is that of somebody who holds the role, or a tagged one that they sponsor: the one person whom a
// rule for a person's own devices lets in there.
func (self *TeamAccessView) hostIsHolders(key string, host *aclResolved) bool {
	index := slices.IndexFunc(self.roles, func(role *TeamAccessRole) bool { return role.Key == key })
	return 0 <= index && host.hasOwner && slices.ContainsFunc(self.roles[index].People, func(person *TeamAccessPerson) bool {
		return person.InForce && *person.MemberId == host.owner
	})
}

// Names the rule an answer stands on: the first of the document's grants that compile to it, else an activated grant.
func (self *TeamAccessView) standOn(answer *TeamAccessAnswer, rule *protocol.AclRule) {
	if len(rule.GetSourceRuleId()) != 0 {
		answer.GrantId = hex.EncodeToString(rule.GetRuleId())
		return
	}
	if indexes := self.grantsOf(rule.GetRuleId()); 0 < len(indexes) {
		answer.Rule = self.rules[indexes[0]]
	}
}

// Whether a role or a device reaches a device's port at this device's newest verified state (the file's comment). With
// no policy to answer from it is unknown, never denied.
func (self *Sidecar) CheckTeamAccess(question *TeamAccessQuestion) (*TeamAccessAnswer, error) {
	view, err := self.teamAccessView()
	reason := ""
	switch {
	case errors.Is(err, ErrTeamAccessNotHeld):
		reason = TeamAccessReasonNotHeld
	case errors.Is(err, ErrTeamAccessUpgrade):
		reason = TeamAccessReasonUpgrade
	case errors.Is(err, ErrTeamAccessForked):
		reason = TeamAccessReasonForked
	case err != nil:
		return nil, err
	}
	if reason != "" {
		return &TeamAccessAnswer{Answer: TeamAccessUnknown, Reason: reason}, nil
	}
	return view.Check(question)
}
