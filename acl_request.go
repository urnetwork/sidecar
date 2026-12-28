// §8.6's requests: which requests rule takes a grant a subject asks for, and how long the grant lasts (owner decisions
// 74, 75, 180). A daemon calls MatchAclRequest before it builds a CanonicalAction, to find the rule; api and every
// reader call it again on the action a GrantActivate carries, by the rule_id the action names (acl_grant.go).
//
// A rule takes an ask when the subject holds one of its src atoms, every action asked is one it allows, and every
// destination falls inside one of its targets. The grant lasts what the action asks, else the rule's expiresDefault (1
// h) from now, and never past its maxExpiry (30 days) from now; §13.9's tier caps on publishes are the publish gate's
// (TLS-M5-22, QUOTA), not this one's.
//
// A rule whose maxExpiry is none lets a grant have no end: it stands until it is revoked, its subject is removed or its
// rule leaves the document. An end is a time everywhere it is stored, so such a grant's is a time in the year 2200
// (AclGrantNoEnd), and every reader compares it as any other; what shows an end asks AclGrantHasNoEnd first. The
// implicit document gives it for mail's listen alone (owner decision 1152).
//
// A CanonicalAction shows api its grant fields in clear (QD-064), so grant_dst holds only ids and public names, one
// string per destination, in §8.4's resource grammar with every id 32 lowercase hex digits:
//
//	sidecar:<id>[:tcp|udp:<port>]  a sidecar, a port as plan-RECORD-small-readings #10 writes a worker's
//	client:<id>, network:<id>      a client no binding names, another network
//	evs:<repo_id>                  a repo
//	sock:<token path>              an application socket by §9.4's token path, in hex (plan-ACL-folded-grant-state #2)
//	sock:tls/..., sock:smtp/...    a tls/ or smtp/ socket name, in clear as rows carry it
//	dns:<host>                     a published name
//	mail:*                         send, all a server sees of mail (D-ACL-12)
//
// An ip: prefix is refused: a dial or route grant's prefixes and ports ride its action's sealed_detail (owner
// decision 220; QD-740), a CanonicalActionDetail no server opens, and its clear grant_dst names subjects alone. This
// parse reads the clear fields, so a version-4 grant's ask names no port, and its fold is port-limited by its
// sealed_detail's presence (acl_grant.go); the device reads the detail's ports (AclEngine.ActiveGrant). grant_allow
// holds §8.4's action names.
//
// A share's grant (§8.11; the owner's answer to acl-m6-03-share-grant-subject, QD-820) names the other network in
// share_network_id, beside its subject, which stays the requesting sidecar. A requests rule takes it by its src, where
// that names the network: network:*, the implicit document's shares rule, or network:<net> for that network. The
// requester holds no network atom, so it need only stand; no rule whose src names no network takes a share, and none
// takes a grant that is no share through a network: src. A share's ask is one of two halves, as §8.11 has them:
//
//	inbound   this network grants the other reach to its own resources: no destination names a network, each falls
//	          inside the rule's targets, and the grant folds to a rule whose src is the other network's atom
//	outbound  this network grants its subject reach to the other: every destination is network:<the other>, which
//	          the rule's src names, so its targets are not asked, and the grant folds to a rule whose src is the
//	          subject and whose target is that network
//
// A share's destination naming any other network, a share that mixes the halves, and one asking more than dial or
// route are refused, the closed direction.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Why no requests rule takes an ask: no rule has its id, its subject holds no src atom, it asks an action or a
// destination outside the rule, or its expiry is past the rule's maximum or already gone.
var ErrAclRequestNoMatch = errors.New("no requests rule takes the grant")

// A grant_dst or grant_allow entry this build cannot read.
var ErrAclGrantFieldInvalid = errors.New("grant field invalid")

// §8.5's expiresDefault and maxExpiry, which compile writes into each AclRequestRule; a rule that leaves one 0 takes
// these, the format's defaults.
const (
	aclRequestDefaultExpiryMs = int64(60 * 60 * 1000)
	aclRequestMaxExpiryMs     = int64(30 * 24 * 60 * 60 * 1000)
)

// What maxExpiry none is, in a parsed rule and its row: a grant's longest, which reaches past the year 2200 from any day
// of this century's, and is within what a time.Duration holds.
const AclMaxExpiryNone = 250 * 365 * 24 * time.Hour

// The year whose times are the ends of grants that have none, its first millisecond and its count of them.
const (
	aclGrantNoEndMs     = int64(7_258_118_400_000)
	aclGrantNoEndYearMs = int64(365 * 24 * 60 * 60 * 1000)
)

// The end to ask for a grant with no end, first asked at askTime. Two asks are two requests, so each has a time of its
// own in the year: a grant that was revoked is asked for again by another action than the one its decision is spent on.
func AclGrantNoEnd(askTime time.Time) time.Time {
	return time.UnixMilli(aclGrantNoEndMs + max(askTime.UnixMilli(), 0)%aclGrantNoEndYearMs).UTC()
}

// Whether a grant's end, in unix milliseconds, says that it has none: 0 as a document's rule has it, or AclGrantNoEnd's.
func AclGrantHasNoEnd(endMs int64) bool {
	return endMs == 0 || aclGrantNoEndMs <= endMs
}

// One grant a subject asks for, as a requests rule judges it.
type AclGrantAsk struct {
	// The sidecar the grant is for, CanonicalAction.subject.
	Subject Id
	// The destinations as rows carry them, and the ports grant_dst names, which apply to every destination.
	Dst   []*protocol.AclTarget
	Ports []*protocol.AclPortRange
	// The actions asked.
	Allow []protocol.AclAction
	// When the grant ends, ms since the epoch; 0 asks for the rule's default.
	ExpiresMs int64
	// The requests rule's id, or empty to take the first rule, in the rows' order, that takes the ask.
	RuleId []byte
	// A share's other network, CanonicalAction.share_network_id (§8.11; QD-820); the zero id for a grant that is no
	// share.
	ShareNetworkId Id
	// The one agent a version-10 request is for, its level and its limit; nil for every other ask.
	agent *aclAgentTerms
}

// Whether the ask is a share's (§8.11).
func (self *AclGrantAsk) share() bool {
	return self.ShareNetworkId != (Id{})
}

// Holds a share's ask to one of §8.11's halves, and answers whether it is the outbound one, whose destinations all
// name the share's network; the inbound one's name no network. A destination naming another network, a share mixing
// the halves, one with no destination, and one asking more than dial or route are refused. The ids stay out of the
// errors, which a log may carry (I-13).
func (self *AclGrantAsk) shareHalf() (outbound bool, err error) {
	for _, action := range self.Allow {
		if action != protocol.AclAction_ACL_ACTION_DIAL && action != protocol.AclAction_ACL_ACTION_ROUTE {
			return false, fmt.Errorf("%w: a share asking more than dial or route", ErrAclGrantFieldInvalid)
		}
	}
	networkCount := 0
	for _, target := range self.Dst {
		if len(target.GetNetworkId()) == 0 {
			continue
		}
		if !bytes.Equal(target.GetNetworkId(), self.ShareNetworkId.Bytes()) {
			return false, fmt.Errorf("%w: a share's destination naming another network than its own", ErrAclGrantFieldInvalid)
		}
		networkCount += 1
	}
	switch {
	case len(self.Dst) == 0:
		return false, fmt.Errorf("%w: a share with no destination", ErrAclGrantFieldInvalid)
	case networkCount == 0:
		return false, nil
	case networkCount == len(self.Dst):
		return true, nil
	}
	return false, fmt.Errorf("%w: a share naming its network beside other destinations", ErrAclGrantFieldInvalid)
}

// The rule that takes an ask, and the grant's end.
type AclRequestMatch struct {
	Rule *protocol.AclRequestRule
	// ms since the epoch.
	ExpiresMs int64
}

// 32 lowercase hex digits as an id.
func aclParseHexId(text string) (Id, error) {
	if len(text) != 2*len(Id{}) || strings.ToLower(text) != text {
		return Id{}, fmt.Errorf("%w: an id of %d characters", ErrAclGrantFieldInvalid, len(text))
	}
	idBytes, err := hex.DecodeString(text)
	if err != nil {
		return Id{}, fmt.Errorf("%w: an id not in hex", ErrAclGrantFieldInvalid)
	}
	return Id(idBytes), nil
}

// One grant_dst entry: its target, and the port it names, nil for none.
func ParseAclGrantDst(dst string) (*protocol.AclTarget, *protocol.AclPortRange, error) {
	kind, value, found := strings.Cut(dst, ":")
	if !found || value == "" {
		return nil, nil, fmt.Errorf("%w: grant_dst %q", ErrAclGrantFieldInvalid, kind)
	}
	switch kind {
	case "sidecar":
		idText, portText, hasPort := strings.Cut(value, ":")
		sidecarId, err := aclParseHexId(idText)
		if err != nil {
			return nil, nil, err
		}
		target := &protocol.AclTarget{SidecarId: sidecarId.Bytes()}
		if !hasPort {
			return target, nil, nil
		}
		protocolName, portDigits, found := strings.Cut(portText, ":")
		ipProtocol := map[string]uint32{"tcp": 6, "udp": 17}[protocolName]
		port, err := strconv.ParseUint(portDigits, 10, 16)
		if !found || ipProtocol == 0 || err != nil || port == 0 || strconv.FormatUint(port, 10) != portDigits {
			return nil, nil, fmt.Errorf("%w: a sidecar's port", ErrAclGrantFieldInvalid)
		}
		return target, &protocol.AclPortRange{Protocol: ipProtocol, First: uint32(port), Last: uint32(port)}, nil
	case "client", "network", "evs":
		id, err := aclParseHexId(value)
		if err != nil {
			return nil, nil, err
		}
		switch kind {
		case "client":
			return &protocol.AclTarget{ClientId: id.Bytes()}, nil, nil
		case "network":
			return &protocol.AclTarget{NetworkId: id.Bytes()}, nil, nil
		}
		if id == (Id{}) {
			return nil, nil, fmt.Errorf("%w: the wildcard repo is no grant's", ErrAclGrantFieldInvalid)
		}
		return &protocol.AclTarget{RepoId: id.Bytes()}, nil, nil
	case "sock":
		if strings.HasPrefix(value, "tls/") || strings.HasPrefix(value, "smtp/") {
			if strings.ContainsAny(value, " \t") {
				return nil, nil, fmt.Errorf("%w: a socket name", ErrAclGrantFieldInvalid)
			}
			return &protocol.AclTarget{PublicName: value}, nil, nil
		}
		tokenPath, err := hex.DecodeString(value)
		if err != nil || strings.ToLower(value) != value || len(tokenPath) == 0 || len(tokenPath)%aclSocketTokenByteCount != 0 {
			return nil, nil, fmt.Errorf("%w: a socket's token path", ErrAclGrantFieldInvalid)
		}
		return &protocol.AclTarget{SocketTokens: [][]byte{tokenPath}}, nil, nil
	case "dns":
		if strings.ContainsAny(value, "/ \t") {
			return nil, nil, fmt.Errorf("%w: a dns host", ErrAclGrantFieldInvalid)
		}
		return &protocol.AclTarget{PublicName: value}, nil, nil
	case "mail":
		if value != "*" {
			return nil, nil, fmt.Errorf("%w: mail aliases are the clients' to check", ErrAclGrantFieldInvalid)
		}
		return &protocol.AclTarget{MailSend: true}, nil, nil
	case "ip":
		return nil, nil, fmt.Errorf("%w: a prefix rides sealed_detail (owner decision 220)", ErrAclGrantFieldInvalid)
	}
	return nil, nil, fmt.Errorf("%w: grant_dst kind %q", ErrAclGrantFieldInvalid, kind)
}

// An ordinary grant_allow entry. SSH belongs to the exact version-8
// action alone and never passes this general parser.
func ParseAclGrantAllow(allow string) (protocol.AclAction, error) {
	for action := protocol.AclAction_ACL_ACTION_DIAL; action <= aclActionMax; action += 1 {
		if !aclComputeAction(action) && aclActionName(action) == allow {
			return action, nil
		}
	}
	return protocol.AclAction_ACL_ACTION_UNSPECIFIED, fmt.Errorf("%w: grant_allow %q", ErrAclGrantFieldInvalid, allow)
}

// §8.4's name of an action.
func aclActionName(action protocol.AclAction) string {
	switch action {
	case protocol.AclAction_ACL_ACTION_DIAL:
		return "dial"
	case protocol.AclAction_ACL_ACTION_LISTEN:
		return "listen"
	case protocol.AclAction_ACL_ACTION_ROUTE:
		return "route"
	case protocol.AclAction_ACL_ACTION_READ:
		return "read"
	case protocol.AclAction_ACL_ACTION_WRITE:
		return "write"
	case protocol.AclAction_ACL_ACTION_ADMIN:
		return "admin"
	case protocol.AclAction_ACL_ACTION_DEPOSIT:
		return "deposit"
	case protocol.AclAction_ACL_ACTION_PUBLISH:
		return "publish"
	case protocol.AclAction_ACL_ACTION_SEND:
		return "send"
	}
	// DESIGN-COMPUTE §16.2's, "" for none
	return aclComputeActionName(action)
}

// The grant a CanonicalAction carries (QD-064's fields 8, 10, 11, 28 and 29): subject, destinations, actions, expiry
// and rule, and a share's other network (field 40; QD-820). Each list must be non-empty and each entry readable, and
// a share's ask one of §8.11's halves (shareHalf). An action with no share_network_id, one stored before the field
// among them, reads as it did.
func ParseAclGrantAction(action *protocol.CanonicalAction) (*AclGrantAsk, error) {
	subjectId, err := IdFromBytes(action.GetSubject())
	if err != nil {
		return nil, fmt.Errorf("%w: a subject of %d bytes", ErrAclGrantFieldInvalid, len(action.GetSubject()))
	}
	if len(action.GetRuleId()) != aclAtomByteCount {
		return nil, fmt.Errorf("%w: a rule_id of %d bytes", ErrAclGrantFieldInvalid, len(action.GetRuleId()))
	}
	if len(action.GetGrantDst()) == 0 || len(action.GetGrantAllow()) == 0 {
		return nil, fmt.Errorf("%w: a grant with no destination or no action", ErrAclGrantFieldInvalid)
	}
	ask := &AclGrantAsk{Subject: subjectId, ExpiresMs: action.GetExpiresMillis(), RuleId: bytes.Clone(action.GetRuleId())}
	if ask.ExpiresMs < 0 {
		return nil, fmt.Errorf("%w: a negative expiry", ErrAclGrantFieldInvalid)
	}
	for _, dst := range action.GetGrantDst() {
		target, ports, err := ParseAclGrantDst(dst)
		if err != nil {
			return nil, err
		}
		ask.Dst = append(ask.Dst, target)
		if ports != nil && !slices.ContainsFunc(ask.Ports, func(existing *protocol.AclPortRange) bool {
			return existing.GetProtocol() == ports.GetProtocol() && existing.GetFirst() == ports.GetFirst()
		}) {
			ask.Ports = append(ask.Ports, ports)
		}
	}
	if action.GetVersion() == canonicalActionVersionHarnessGrant {
		if !aclHarnessGrantAction(action) {
			return nil, fmt.Errorf("%w: invalid Harness grant", ErrAclGrantFieldInvalid)
		}
		ask.Allow = []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH}
		return ask, nil
	}
	if action.GetVersion() == canonicalActionVersionAgentRequest {
		if ask.agent = aclAgentRequestTerms(action); ask.agent == nil {
			return nil, fmt.Errorf("%w: invalid request for one agent", ErrAclGrantFieldInvalid)
		}
		ask.Allow = []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH}
		return ask, nil
	}
	for _, allow := range action.GetGrantAllow() {
		action, err := ParseAclGrantAllow(allow)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ask.Allow, action) {
			ask.Allow = append(ask.Allow, action)
		}
	}
	if shareNetworkIdBytes := action.GetShareNetworkId(); len(shareNetworkIdBytes) != 0 {
		shareNetworkId, err := IdFromBytes(shareNetworkIdBytes)
		if err != nil || shareNetworkId == (Id{}) {
			return nil, fmt.Errorf("%w: a share_network_id that is no network's id", ErrAclGrantFieldInvalid)
		}
		ask.ShareNetworkId = shareNetworkId
		if _, err := ask.shareHalf(); err != nil {
			return nil, err
		}
	}
	return ask, nil
}

// The requests rule that takes an ask at state and now, and the grant's end (§8.6's requests).
func MatchAclRequest(state *AclState, ask *AclGrantAsk, now time.Time) (*AclRequestMatch, error) {
	if state == nil || ask == nil || len(ask.Dst) == 0 || len(ask.Allow) == 0 {
		return nil, fmt.Errorf("%w: an empty ask", ErrAclRequestNoMatch)
	}
	nowMs := now.UnixMilli()
	requester := state.requesterFor(ask, nowMs)
	if requester == nil {
		return nil, fmt.Errorf("%w: a subject that does not stand", ErrAclRequestNoMatch)
	}
	if ask.share() {
		if _, err := ask.shareHalf(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAclRequestNoMatch, err)
		}
		if genesis := state.view.Genesis(); genesis != nil && bytes.Equal(genesis.GetNetworkId(), ask.ShareNetworkId.Bytes()) {
			return nil, fmt.Errorf("%w: a share with the network itself", ErrAclRequestNoMatch)
		}
	}
	var tooLong error
	requests := state.rows.GetRequests()
	if ask.assistants() {
		// no rule of a document's gives this address, and none keeps it from its own person
		if !state.takesAssistantAddress(ask, nowMs) {
			return nil, fmt.Errorf("%w: an address for assistants that isn't the asker's own", ErrAclRequestNoMatch)
		}
		requests = []*protocol.AclRequestRule{aclAssistantRequest()}
	}
	for _, rule := range requests {
		if 0 < len(ask.RuleId) && !bytes.Equal(rule.GetRuleId(), ask.RuleId) {
			continue
		}
		if ask.harnessRequest() && state.harnessRequestOwner(rule, ask, now) == (Id{}) {
			continue
		}
		if !isAclAssistantRequest(rule.GetRuleId()) && !state.requestTakes(rule, requester, ask) {
			continue
		}
		expiresMs, maxMs := aclRequestGrantEnd(rule, ask.ExpiresMs, nowMs)
		switch {
		case expiresMs <= nowMs:
			return nil, fmt.Errorf("%w: a grant already expired", ErrAclRequestNoMatch)
		case nowMs+maxMs < expiresMs:
			// another rule may give the longer grant, as mail_rules' gives a receiver what the implicit document's first
			// request gives for a week alone
			tooLong = fmt.Errorf("%w: a grant past the rule's maxExpiry", ErrAclRequestNoMatch)
			continue
		}
		return &AclRequestMatch{Rule: rule, ExpiresMs: expiresMs}, nil
	}
	if tooLong != nil {
		return nil, tooLong
	}
	return nil, ErrAclRequestNoMatch
}

// The requests rule that takes an ask for the longest time, whatever end the ask names, and that time: several rules may
// take one ask, as publish_until_ended's stands beside the implicit document's first request.
func longestAclRequest(state *AclState, ask *AclGrantAsk, now time.Time) (*protocol.AclRequestRule, time.Duration, error) {
	if state == nil || ask == nil {
		return nil, 0, fmt.Errorf("%w: an empty ask", ErrAclRequestNoMatch)
	}
	asked := *ask
	asked.ExpiresMs = 0
	var longest *protocol.AclRequestRule
	longestMs, refusal := int64(0), ErrAclRequestNoMatch
	for _, rule := range state.rows.GetRequests() {
		asked.RuleId = rule.GetRuleId()
		match, err := MatchAclRequest(state, &asked, now)
		if err != nil {
			refusal = err
			continue
		}
		if _, maxMs := aclRequestGrantEnd(match.Rule, 0, now.UnixMilli()); longestMs < maxMs {
			longest, longestMs = match.Rule, maxMs
		}
	}
	if longest == nil {
		return nil, 0, refusal
	}
	return longest, time.Duration(longestMs) * time.Millisecond, nil
}

// A grant's end under a requests rule, ms since the epoch, and the longest the rule lets a grant run, in ms: the end
// asked, else nowMs plus the rule's default lifetime, a rule that leaves a lifetime 0 taking the format's (§8.5's
// expiresDefault and maxExpiry). MatchAclRequest judges the end against the longest; a GrantActivate's fold takes the
// end as it is, at its check and at a base's re-application alike (acl_grant.go).
func aclRequestGrantEnd(rule *protocol.AclRequestRule, askedMs int64, nowMs int64) (endMs int64, maxMs int64) {
	defaultMs, maxMs := aclRequestDefaultExpiryMs, aclRequestMaxExpiryMs
	if seconds := rule.GetDefaultExpirySeconds(); 0 < seconds {
		defaultMs = seconds * 1000
	}
	if seconds := rule.GetMaxExpirySeconds(); 0 < seconds {
		maxMs = seconds * 1000
	}
	endMs = askedMs
	if endMs == 0 {
		endMs = nowMs + min(defaultMs, maxMs)
	}
	return endMs, maxMs
}

// Whether a requests rule's src names a share's network (QD-820): network:*, whose atom has no row and names every
// network here, or network:<net>'s derived atom over that id. The atoms are compared as bytes: a network a rule names
// needs no row for the match, and a row's network_ids are not asked, since the atom is derived from the one id.
func aclRequestSrcNamesNetwork(rule *protocol.AclRequestRule, networkId Id) bool {
	wildcard := aclNetworkWildcardAtom()
	named := AclDerivedAtom(AclDerivedAtomNetwork, networkId.Bytes())
	for _, atomBytes := range rule.GetSrcAtoms() {
		if bytes.Equal(atomBytes, wildcard.Bytes()) || bytes.Equal(atomBytes, named.Bytes()) {
			return true
		}
	}
	return false
}

// Whether a requests rule's src names some network but networkId: network:*, or network:<net>, whose atom's row holds
// that network (acl_compile_atoms.go).
func (self *AclState) requestSrcNamesAnotherNetwork(rule *protocol.AclRequestRule, networkId []byte) bool {
	wildcard := aclNetworkWildcardAtom()
	for _, atomBytes := range rule.GetSrcAtoms() {
		if bytes.Equal(atomBytes, wildcard.Bytes()) {
			return true
		}
		for _, row := range self.rows.GetAtoms() {
			if bytes.Equal(row.GetAtom(), atomBytes) &&
				slices.ContainsFunc(row.GetNetworkIds(), func(named []byte) bool { return !bytes.Equal(named, networkId) }) {
				return true
			}
		}
	}
	return false
}

// Whether the policy could grant dst, resources of this network, to another network that is not known yet: what an
// invite asks before its code is made (§8.11). Some requests rule must name a network in its src, give every action and
// cover every destination, as MatchAclRequest asks of the share's grant once a network accepted; ErrAclRequestNoMatch
// where none does. It is no grant and decides none: the network that accepts may be another than the one a rule names,
// and the grant is matched again, for it, when the share is activated.
func MatchAclShareInvite(state *AclState, subject Id, dst []*protocol.AclTarget, allow []protocol.AclAction, now time.Time) error {
	if state == nil || len(dst) == 0 || len(allow) == 0 {
		return fmt.Errorf("%w: an empty ask", ErrAclRequestNoMatch)
	}
	requester := state.sidecarState(subject)
	if requester == nil || requester.hardDeny(now.UnixMilli()) != 0 {
		return fmt.Errorf("%w: a subject that does not stand", ErrAclRequestNoMatch)
	}
	networkId := state.view.Genesis().GetNetworkId()
	for _, rule := range state.rows.GetRequests() {
		if state.requestSrcNamesAnotherNetwork(rule, networkId) && aclRequestGivesActions(rule, allow) && state.requestCovers(rule, requester, dst) {
			return nil
		}
	}
	return ErrAclRequestNoMatch
}

// Whether a requests rule takes the ask: the requester in its src, or for a share its network named by the src, every
// action among its own, every destination inside one of its targets. A share's outbound half names its network alone,
// which the src took, so its targets are not asked.
func (self *AclState) requestTakes(rule *protocol.AclRequestRule, requester *aclSidecarState, ask *AclGrantAsk) bool {
	inSrc := false
	shareOutbound := false
	if ask.share() {
		outbound, err := ask.shareHalf()
		if err != nil {
			return false
		}
		shareOutbound = outbound
		inSrc = aclRequestSrcNamesNetwork(rule, ask.ShareNetworkId)
	} else {
		for _, atomBytes := range rule.GetSrcAtoms() {
			atom, err := IdFromBytes(atomBytes)
			if err != nil {
				continue
			}
			atomIndex, found := self.atomIndexes[atom]
			if !found {
				continue
			}
			if _, holds := slices.BinarySearch(requester.atoms, atomIndex); holds {
				inSrc = true
				break
			}
		}
	}
	if !inSrc {
		return false
	}
	if !aclRequestGivesActions(rule, ask.Allow) {
		return false
	}
	return shareOutbound || self.requestCovers(rule, requester, ask.Dst)
}

// Whether every action is among the rule's own.
func aclRequestGivesActions(rule *protocol.AclRequestRule, actions []protocol.AclAction) bool {
	for _, action := range actions {
		if !slices.Contains(rule.GetActions(), uint32(action)) {
			return false
		}
	}
	return true
}

// Whether every destination is inside one of the rule's targets, for the requester.
func (self *AclState) requestCovers(rule *protocol.AclRequestRule, requester *aclSidecarState, dst []*protocol.AclTarget) bool {
	for _, target := range dst {
		if !slices.ContainsFunc(rule.GetTargets(), func(ruleTarget *protocol.AclTarget) bool {
			return self.requestTargetCovers(ruleTarget, target, requester)
		}) {
			return false
		}
	}
	return true
}

// The id an id field holds, false for a field of any other size: request rules are no part of what NewAclState
// checks, and an ask's targets are its caller's, so neither is trusted to be well formed.
func aclTargetId(idBytes []byte) (Id, bool) {
	id, err := IdFromBytes(idBytes)
	return id, err == nil
}

// Whether a requests rule's target takes one destination of a grant, for the requester.
func (self *AclState) requestTargetCovers(ruleTarget *protocol.AclTarget, target *protocol.AclTarget, requester *aclSidecarState) bool {
	switch {
	case len(ruleTarget.GetAtom()) != 0:
		atom, err := IdFromBytes(ruleTarget.GetAtom())
		if err != nil {
			return false
		}
		if autogroup, isAutogroup := aclAtomAutogroup(atom); isAutogroup && autogroup == protocol.AclAutogroup_ACL_AUTOGROUP_SELF {
			destinationId, ok := aclTargetId(target.GetSidecarId())
			destination := self.sidecarState(destinationId)
			return ok && destination != nil && destination.valid && destination.hasOwner && requester.hasOwner &&
				destination.owner == requester.owner
		}
		atomIndex, found := self.atomIndexes[atom]
		if !found {
			return false
		}
		switch {
		case bytes.Equal(target.GetAtom(), ruleTarget.GetAtom()):
			return true
		case len(target.GetSidecarId()) != 0:
			destinationId, ok := aclTargetId(target.GetSidecarId())
			destination := self.sidecarState(destinationId)
			if !ok || destination == nil {
				return false
			}
			_, holds := slices.BinarySearch(destination.atoms, atomIndex)
			return holds
		case len(target.GetNetworkId()) != 0:
			networkId, ok := aclTargetId(target.GetNetworkId())
			return ok && slices.Contains(self.networkAtoms[networkId], atomIndex)
		case len(target.GetClientId()) != 0:
			clientId, ok := aclTargetId(target.GetClientId())
			return ok && slices.Contains(self.clientAtoms[clientId], atomIndex)
		}
		return false
	case len(ruleTarget.GetSidecarId()) != 0:
		_, ok := aclTargetId(target.GetSidecarId())
		return ok && bytes.Equal(ruleTarget.GetSidecarId(), target.GetSidecarId())
	case len(ruleTarget.GetNetworkId()) != 0:
		_, ok := aclTargetId(target.GetNetworkId())
		return ok && bytes.Equal(ruleTarget.GetNetworkId(), target.GetNetworkId())
	case len(ruleTarget.GetClientId()) != 0:
		_, ok := aclTargetId(target.GetClientId())
		return ok && bytes.Equal(ruleTarget.GetClientId(), target.GetClientId())
	case len(ruleTarget.GetRepoId()) != 0:
		repoId, ok := aclTargetId(target.GetRepoId())
		ruleRepoId, ruleOk := aclTargetId(ruleTarget.GetRepoId())
		if !ok || !ruleOk {
			return false
		}
		if repoId == ruleRepoId {
			return true
		}
		repo := self.repos[repoId]
		return ruleRepoId == (Id{}) && repo != nil && repo.wildcardReaches()
	case len(ruleTarget.GetSocketTokens()) != 0 || ruleTarget.GetSocketPrefix():
		if len(target.GetSocketTokens()) != 1 {
			return false
		}
		socket := aclSocketTarget{prefix: ruleTarget.GetSocketPrefix()}
		for _, tokenPath := range ruleTarget.GetSocketTokens() {
			if 0 < len(tokenPath) {
				socket.tokenPaths = append(socket.tokenPaths, tokenPath)
			}
		}
		return socket.covers(target.GetSocketTokens()[0])
	case ruleTarget.GetPublicName() != "":
		pattern, name := ruleTarget.GetPublicName(), target.GetPublicName()
		if name == "" || strings.Contains(pattern, "/") != strings.Contains(name, "/") {
			return false
		}
		if strings.Contains(pattern, "/") {
			return aclPublicSocketCovers(pattern, name)
		}
		return aclDnsHostCovers(pattern, name)
	case ruleTarget.GetMailSend():
		return target.GetMailSend()
	}
	return false
}
