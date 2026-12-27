//go:build !ios_extension

// The words of an act that lasts and that the person at this computer started themselves (owner decision 1472;
// approval_unlock.go's started row), for the unlock that approves it: what it lets happen, for whom, and for how long. All
// of it comes from the action's own typed fields, its detail opened here, the port and the name that the request binds, and
// the names that this network's config gives its devices. No text that a caller sends is among them. What doesn't fit the
// Linux prompt whole, or can't be read here, has no words, and then no unlock approves it.
//
// Safe for concurrent use.

package sidecar

import (
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many places a prompt names one by one. More say so by their count.
const approvalStartPlaceMaxCount = 4

// The word of this computer's own ledger on whether its person started what request asks. False where nobody can tell.
func (self *ApprovalInbox) startedByPerson(request *StoredApprovalRequest) bool {
	state, err := self.args.Ledger.State(request.ApprovalId())
	return err == nil && state != nil && state.Person && slices.Equal(state.Request, request.Bytes)
}

// ApprovalInbox.startedByPerson of this Sidecar's own gate.
func (self *Sidecar) approvalStartedHere(request *StoredApprovalRequest) bool {
	gate, err := self.ApprovalGate()
	return err == nil && gate.inbox.startedByPerson(request)
}

// Whether request is an act that lasts and that this computer's person started, which its unlock may approve.
func (self *ApprovalApprover) started(request *StoredApprovalRequest, requesterId Id) bool {
	return self.startedHere != nil && approvalUnlockSingle(request.Action, requesterId) != nil &&
		approvalUnlockStarts(request.Action, requesterId) == nil && self.startedHere(request)
}

// Whether what action lets happen goes on after the run it is asked in: every start but a higher limit for one run.
func approvalStartLasts(action *protocol.CanonicalAction) bool {
	return SidecarActionKind(action.GetKind()) != SidecarActionComputeBudgetRaise || action.GetBudget().GetPeriod() != approvalComputeBudgetPeriodRun
}

// What request lets happen from now on, for the prompt; empty for one whose words nobody wrote, or that a prompt could not
// show whole.
func (self *ApprovalApprover) startAct(request *StoredApprovalRequest, requesterId Id) string {
	act := self.startWords(request, requesterId)
	if approvalKeyActMaxCount < utf8.RuneCountInString(act) {
		return ""
	}
	return act
}

// startAct's words, however long.
func (self *ApprovalApprover) startWords(request *StoredApprovalRequest, requesterId Id) string {
	action := request.Action.Action
	name := approvalUnlockName
	until := approvalStartUntil(action.GetExpiresMillis())
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionPublish:
		return approvalStartPublish(action, request.Request.GetLocalPort()) + until
	case SidecarActionListen:
		// it reads as the action's own destination (readListenName)
		socket := request.Request.GetSocketName()
		if socket == "" {
			return ""
		}
		return "let this computer take the connections to " + name(socket) + " in this network" + until
	case SidecarActionForward:
		if places := self.startPlaces(request, requesterId); places != "" {
			return places + until
		}
	case SidecarActionExpose:
		places := []string{}
		if action.GetTargetPort() != 0 {
			places = append(places, "port "+strconv.FormatUint(uint64(action.GetTargetPort()), 10)+" of this computer")
		}
		for _, cidr := range action.GetCidrs() {
			if prefix, err := netip.ParsePrefix(cidr); err != nil {
				return ""
			} else if prefix.Bits() == 0 {
				places = append(places, "the internet through this computer")
			} else {
				places = append(places, name(cidr)+" through this computer")
			}
		}
		if len(places) != 0 {
			return "let this network's devices reach " + approvalStartList(places) + until
		}
	case SidecarActionEgressChange:
		return self.startEgress(action, requesterId)
	case SidecarActionComputeBudgetRaise:
		// the agent whose limit it is stands beside it, by its name (approvalStartAgent)
		budget := action.GetBudget()
		period := map[uint32]string{approvalComputeBudgetPeriodDay: "a day", approvalComputeBudgetPeriodMonth: "a month",
			approvalComputeBudgetPeriodRun: "in its run"}[budget.GetPeriod()]
		if period == "" || approvalStartAgent(action) == (Id{}) {
			return ""
		}
		return "raise the spending limit to " + approvalUnlockUsd(budget.GetAmount()) + " " + period + ", from " + approvalUnlockUsd(budget.GetCurrent())
	case SidecarActionProgramShare, SidecarActionProgramSchedule:
		return approvalKeyWords(action)
	case SidecarActionAliasCreate:
		return "make the mail address " + name(action.GetAlias()) + ", whose mail everyone in the group " + name(action.GetAliasGroup()) + " reads"
	case SidecarActionMailTlsUnauthenticated:
		// a domain that the prompt would cut is not the one that the person was shown
		domain := name(action.GetHost())
		if domain == "" || domain != action.GetHost() {
			return ""
		}
		return "let this computer send mail to " + domain + " though its mail server can't be authenticated, so that somebody between this computer and that server could read it" + until
	case SidecarActionThreadsFinish:
		plan, err := readThreadFinishAction(action.GetDeviceAction())
		if err != nil {
			return ""
		}
		repositories := []string{}
		for _, step := range plan.Items {
			if repository := name(step.Repository); !slices.Contains(repositories, repository) {
				repositories = append(repositories, repository)
			}
		}
		if len(repositories) == 0 || approvalStartPlaceMaxCount < len(repositories) {
			return ""
		}
		return "finish the open work that one plan shows, and from now on all finished work in " + approvalStartList(repositories) + " without asking"
	}
	return ""
}

// The agent that a start's prompt names beside the act: the one whose spending limit it raises, zero for every other start,
// which the person asks and no agent.
func approvalStartAgent(action *protocol.CanonicalAction) Id {
	if SidecarActionKind(action.GetKind()) != SidecarActionComputeBudgetRaise {
		return Id{}
	}
	agentId, err := IdFromBytes(action.GetBudget().GetAgentId())
	if err != nil {
		return Id{}
	}
	return agentId
}

// How long a grant that ends at endMs lasts, as the end of a sentence.
func approvalStartUntil(endMs int64) string {
	if AclGrantHasNoEnd(endMs) {
		return ", with no end"
	}
	return ", until " + time.UnixMilli(endMs).UTC().Format("2006-01-02 15:04") + " UTC"
}

// "a", "a and b", "a, b and c", with the rest of a long list as its count.
func approvalStartList(places []string) string {
	if approvalStartPlaceMaxCount < len(places) {
		more := len(places) - approvalStartPlaceMaxCount + 1
		places = append(slices.Clone(places[:approvalStartPlaceMaxCount-1]), strconv.Itoa(more)+" more")
	}
	if len(places) == 1 {
		return places[0]
	}
	last := len(places) - 1
	return strings.Join(places[:last], ", ") + " and " + places[last]
}

// Who a published name lets in, by its audience.
var approvalStartAudiences = map[protocol.AclAudience]string{
	protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED:    "this network's members",
	protocol.AclAudience_ACL_AUDIENCE_MEMBERS:        "this network's members",
	protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE: "this network's members, on their own devices",
	protocol.AclAudience_ACL_AUDIENCE_LINK:           "anyone who has its link",
	protocol.AclAudience_ACL_AUDIENCE_PUBLIC:         "everyone on the internet",
	protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS:       "anyone who has a URnetwork account",
	protocol.AclAudience_ACL_AUDIENCE_INVITED:        "the people you invite to it",
}

// What a publish opens, at which address and to whom, without its end. localPort is the request's.
func approvalStartPublish(action *protocol.CanonicalAction, localPort uint32) string {
	audience := approvalStartAudiences[protocol.AclAudience(action.GetAudience())]
	if audience == "" {
		return ""
	}
	what := "a program on this computer"
	if localPort != 0 {
		what = "port " + strconv.FormatUint(uint64(localPort), 10) + " of this computer"
	}
	act := "let " + audience + " reach " + what + " at " + approvalUnlockName(action.GetHost())
	if port := action.GetPort(); port != 0 && port != 443 {
		act += " port " + strconv.FormatUint(uint64(port), 10)
	}
	if protocol.AclAppMode(action.GetAppMode()) == protocol.AclAppMode_ACL_APP_MODE_RAW {
		act += ", by any kind of connection"
	}
	if action.GetOpenRoutes() {
		act += ", with some pages open to everyone"
	}
	switch protocol.AclVisitorPays(action.GetVisitorPays()) {
	case protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK:
		act += ", where visitors may be asked to pay for what they use"
	case protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED:
		act += ", where visitors pay for what they use"
	}
	return act
}

// What a forward or a share reaches, and who does, without its end; empty where this device can't read it.
func (self *ApprovalApprover) startPlaces(request *StoredApprovalRequest, requesterId Id) string {
	action := request.Action.Action
	detail, err := self.openDetail(request)
	if err != nil || detail == nil {
		return ""
	}
	share := ""
	if id, err := IdFromBytes(action.GetShareNetworkId()); err == nil && id != (Id{}) {
		share = "the other network " + hex.EncodeToString(id.Bytes())
	}
	places := []string{}
	for _, port := range aclGrantDialPortsOf(detail) {
		places = append(places, approvalStartPorts(port.ports)+" of "+self.startDevice(port.sidecarId, requesterId))
	}
	if len(places) == 0 {
		route, unread := aclGrantRouteOfDetail(detail)
		if unread != aclGrantRouteUnreadNone || len(route.Cidrs) == 0 {
			return ""
		}
		for _, prefix := range route.Cidrs {
			place := approvalUnlockName(prefix.String())
			if prefix.IsSingleIP() {
				place = approvalUnlockName(prefix.Addr().String())
			}
			places = append(places, place)
		}
		if len(route.Ports) != 0 {
			ports := []string{}
			for _, portRange := range route.Ports {
				ports = append(ports, approvalStartPorts(portRange))
			}
			places = []string{approvalStartList(ports) + " at " + approvalStartList(places)}
		}
	}
	through := []string{}
	for _, dst := range action.GetGrantDst() {
		target, _, err := ParseAclGrantDst(dst)
		if err != nil {
			return ""
		}
		if id, err := IdFromBytes(target.GetSidecarId()); err == nil {
			through = append(through, self.startDevice(id, requesterId))
		}
	}
	reach := " reach " + approvalStartList(places)
	switch {
	case share == "":
		return "let this computer" + reach + approvalStartThrough(places, through)
	case len(through) == 0:
		// its outbound half, whose one destination is that network
		return "let this computer" + reach + " of " + share
	}
	return "let " + share + reach + " on " + approvalStartList(through)
}

// Which devices the places lie behind, where the places don't name them.
func approvalStartThrough(places []string, through []string) string {
	if len(through) == 0 || slices.ContainsFunc(places, func(place string) bool { return strings.HasSuffix(place, " of "+through[0]) }) {
		return ""
	}
	return " through " + approvalStartList(through)
}

// "TCP port 5432", "UDP ports 5000 to 5010", "port 80".
func approvalStartPorts(portRange AclPortRange) string {
	words := map[uint32]string{bridgeProtocolTcp: "TCP ", bridgeProtocolUdp: "UDP "}[portRange.Protocol]
	first, last := strconv.FormatUint(uint64(portRange.First), 10), strconv.FormatUint(uint64(portRange.Last), 10)
	switch {
	case portRange.First == 0 && portRange.Last == 0 || portRange.First <= 1 && portRange.Last == 65535:
		return "every " + words + "port"
	case first == last:
		return words + "port " + first
	}
	return words + "ports " + first + " to " + last
}

// A device by the name that the network's config gives it, with its short id, since two may have one name.
func (self *ApprovalApprover) startDevice(sidecarId Id, requesterId Id) string {
	if sidecarId == requesterId {
		return "this computer"
	}
	short := hex.EncodeToString(sidecarId.Bytes()[:4])
	if deviceName := self.sidecar.deviceNames()[sidecarId]; promptLine(deviceName) != "" {
		return "the device " + approvalUnlockName(deviceName) + " (" + short + ")"
	}
	return "the device " + hex.EncodeToString(sidecarId.Bytes())
}

// How a device goes to the internet from now on.
func (self *ApprovalApprover) startEgress(action *protocol.CanonicalAction, requesterId Id) string {
	subjectId, err := IdFromBytes(action.GetSubject())
	if err != nil {
		return ""
	}
	device := self.startDevice(subjectId, requesterId)
	switch bridge.BridgeEgressMode(action.GetEgressMode()) {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
		return "let " + device + " reach the internet through URnetwork again"
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
		return "give " + device + " no way to the internet"
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		exits := []string{}
		for _, dst := range action.GetGrantDst() {
			if tag, ok := strings.CutPrefix(dst, "tag:"); ok {
				exits = append(exits, "the devices tagged "+approvalUnlockName(tag))
				continue
			}
			target, _, err := ParseAclGrantDst(dst)
			if err != nil {
				return ""
			}
			exitId, err := IdFromBytes(target.GetSidecarId())
			if err != nil {
				return ""
			}
			exits = append(exits, self.startDevice(exitId, requesterId))
		}
		if len(exits) == 0 {
			return ""
		}
		act := "send all that " + device + " sends to the internet through " + approvalStartList(exits)
		if action.GetRequireDefaultEgress() {
			act += ", whose own way out has to stay on"
		}
		return act
	}
	return ""
}
