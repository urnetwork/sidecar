// §8.6's evaluation over one AclState: allowed(s, a, r, t) = not hardDeny(s, a, r, t) and some rule in force
// at t has s in its src, r in its dst, a among its actions and matching ports, within the ceiling. Grants
// form a union over a deny base, with no deny grant and no precedence (D-ACL-2), so a check returns the
// first rule it finds and never weighs one against another.
//
// Rows hold no ports and no CIDRs (plan-BRIDGE-gate-row-prefixes #1), so these are the gates' checks, who
// reaches whom and who holds what: "ports match" and a route's address are the client's, which AclEngine
// adds from AclLocalPolicy through the accept hooks below, on the same candidate rules.
//
// hardDeny here is what the state shows: an unadmitted, revoked or parked sidecar, an admission past its
// not_after, a sidecar whose member left, and a suspended subject. A gate adds abuse halts, quota and an
// unapproved client through AclSubject.Deny. A destination subject hard denied is no destination either:
// a Suspend or a revocation removes its atoms, so no rule names it (§8.6's one switch).
//
// Each check takes now and allocates nothing: it intersects the state's bitsets and reads each candidate
// rule's expiry, so a rule stops at exactly its time.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What allowed a check, or why it refused.
type AclReason int

const (
	// allowed by a rule of the rows: the network's document, the implicit one, or an activated grant
	AclReasonRule AclReason = iota + 1
	// allowed by §8.5's kind defaults, which the binary holds
	AclReasonKindDefault
	// allowed by the repo's folded RepoCreate and RepoAdmin rows
	AclReasonRepoAdmin
	// allowed by a RepoGrant in the repo's access log
	AclReasonRepoGrant
	// allowed by an EvsShare of an owner-bound repo
	AclReasonEvsShare
	// allowed by the audit block (owner decision 63)
	AclReasonAudit

	// refused: no admission, an admission naming neither a member nor tags, or a member who left
	AclReasonUnadmitted
	// refused: a revoked sidecar
	AclReasonRevoked
	// refused: an admission past its not_after
	AclReasonExpired
	// refused: parked by a compromise cascade or a leaked bundle's DelegationRevoke
	AclReasonParked
	// refused: an active Suspend names the subject
	AclReasonSuspended
	// refused: no rule or row in force allows it
	AclReasonNoGrant
	// refused: the rows hold no such repo
	AclReasonNoRepo
	// refused: the repo's newest RepoDelete has no RepoRestore
	AclReasonRepoDeleted
	// refused by the caller: an abuse halt (§21)
	AclReasonAbuseHalt
	// refused by the caller: quota (§20)
	AclReasonQuota
	// refused by the caller: an unapproved client (§7)
	AclReasonUnapproved

	// refused: a leaf of a group for a sidecar that is no member device, a tagged or ephemeral one, which reads by
	// wraps and never takes a seat (D-KEYS-11, §8.12)
	AclReasonNotMemberDevice
	// refused: a leaf of the config or a team directory's group for a device §7.9's leaves rule does not entitle,
	// which reads there by wraps (owner decisions 144, 182)
	AclReasonNotLeafEntitled
	// refused: a leaf past a group's 1,000 seats (D-KEYS-2)
	AclReasonSeatsFull
	// refused: a device of an owner-bound repo's owner without §8.5's consent there, which KF2 parks until the
	// owner's OwnerConfirm (owner decision 126)
	AclReasonUnconsented
	// refused: an AclEngine with no state installed
	AclReasonNoState
	// decided by a repo's prefix rules (DESIGN-DETAILS 16.2.7): a write they allow or leave outside, or
	// EVS_PREFIX_RULE's refusal, which AclPrefixWriteDecision details
	AclReasonPrefixRule
	// allowed by a server gate on membership alone: the network keeps its log in a local store, Community's (D-ACL-26,
	// owner decision 816), so the gate reads no rows of it and the network's own devices and its store's holder
	// enforce its signed policy (§8.10's Community paragraph); every check that is no policy has run before it
	AclReasonLocalStore
)

// A short name for logs and refusals.
func (self AclReason) String() string {
	switch self {
	case AclReasonRule:
		return "rule"
	case AclReasonKindDefault:
		return "kind_default"
	case AclReasonRepoAdmin:
		return "repo_admin"
	case AclReasonRepoGrant:
		return "repo_grant"
	case AclReasonEvsShare:
		return "evs_share"
	case AclReasonAudit:
		return "audit"
	case AclReasonUnadmitted:
		return "unadmitted"
	case AclReasonRevoked:
		return "revoked"
	case AclReasonExpired:
		return "expired"
	case AclReasonParked:
		return "parked"
	case AclReasonSuspended:
		return "suspended"
	case AclReasonNoGrant:
		return "no_grant"
	case AclReasonNoRepo:
		return "no_repo"
	case AclReasonRepoDeleted:
		return "repo_deleted"
	case AclReasonAbuseHalt:
		return "abuse_halt"
	case AclReasonQuota:
		return "quota"
	case AclReasonUnapproved:
		return "unapproved"
	case AclReasonNotMemberDevice:
		return "not_member_device"
	case AclReasonNotLeafEntitled:
		return "not_leaf_entitled"
	case AclReasonSeatsFull:
		return "seats_full"
	case AclReasonUnconsented:
		return "unconsented"
	case AclReasonNoState:
		return "no_state"
	case AclReasonPrefixRule:
		return "prefix_rule"
	case AclReasonLocalStore:
		return "local_store"
	}
	return "unknown"
}

// One check's answer, naming the rule or delta that allowed it, or the reason it refused (§8.17). A value:
// returning it allocates nothing, and the rows it points into must not be changed.
type AclDecision struct {
	Allowed bool
	Reason  AclReason
	// The rule that allowed it, for AclReasonRule: its rule_id, and a publish's audience, app_mode and pin.
	Rule *protocol.AclRule
	// For an access-log row or an EvsShare, the position of the entry that carried it (§8.8).
	At uint64
	// Where Rule allowed a sidecar, the end of that sidecar's own admission in Unix milliseconds, 0 for one with none: from
	// then on it is denied whatever end Rule has.
	SubjectExpires int64
}

// A refusal.
func aclDeny(reason AclReason) AclDecision {
	return AclDecision{Reason: reason}
}

// An allow by a rule.
func aclAllowRule(rule *aclRule) AclDecision {
	return AclDecision{Allowed: true, Reason: AclReasonRule, Rule: rule.row}
}

// The receiver socket of a network's mail, and the prefix of a Team scope's (§9.4: smtp/25/mx.<scope>).
const aclMailReceiverName = "smtp/25/mx"

// One socket as a check names it: an application socket by §9.4's token path, t_1 || ... || t_n, or a
// tls/ or smtp/ name in clear. Exactly one is set.
type AclSocketName struct {
	NameToken  []byte
	PublicName string
}

// A subject resolved against the state once per check, on the caller's stack.
type aclResolved struct {
	subject *AclSubject
	// the indexed sidecar, or nil for every other kind
	sidecar *aclSidecarState
	deny    AclReason
	// for a subject that is no indexed sidecar: the autogroups it holds and its atoms by source
	autogroups     uint32
	idAtoms        []int32
	memberAtoms    []int32
	principalAtoms []int32
	// the member autogroup:self and approvers read
	owner    Id
	hasOwner bool
}

// Resolves a subject at nowMs: its hard denies and what it holds.
func (self *AclState) resolve(subject *AclSubject, nowMs int64) aclResolved {
	resolved := aclResolved{subject: subject}
	switch subject.Kind {
	case AclSubjectSidecar:
		sidecar := self.sidecarState(subject.Id)
		if sidecar == nil {
			resolved.deny = AclReasonUnadmitted
			break
		}
		resolved.sidecar = sidecar
		resolved.owner = sidecar.owner
		resolved.hasOwner = sidecar.hasOwner
		resolved.deny = sidecar.hardDeny(nowMs)
	case AclSubjectClient:
		resolved.autogroups = aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_UNTAGGED) |
			aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
		resolved.idAtoms = self.clientAtoms[subject.Id]
		if subject.Principal != "" {
			resolved.principalAtoms = self.principalAtoms[subject.Principal]
		}
		if subject.MemberId != (Id{}) {
			member := self.view.Member(subject.MemberId)
			if member == nil {
				// an app device whose member left is no subject of this network
				resolved.deny = AclReasonUnadmitted
				break
			}
			resolved.memberAtoms = self.memberAtoms[subject.MemberId]
			resolved.autogroups |= aclRoleAutogroups(member.GetRole())
			resolved.owner = subject.MemberId
			resolved.hasOwner = true
		}
		if self.suspendNames(subject.Id) || subject.MemberId != (Id{}) && self.suspendNames(subject.MemberId) {
			// a person's app device or login stops with the person
			resolved.deny = AclReasonSuspended
		}
	case AclSubjectRemote:
		resolved.idAtoms = self.networkAtoms[subject.Id]
	case AclSubjectPublic:
		resolved.autogroups = aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_PUBLIC)
	default:
		resolved.deny = AclReasonUnadmitted
	}
	if resolved.deny == 0 && subject.Deny != 0 {
		resolved.deny = subject.Deny
	}
	return resolved
}

// Resolves the sidecar that made a record, for what the record may still claim (§15.8): its member or its tags, which its
// row keeps after the device is gone. One that was revoked, ended, parked or suspended does nothing more itself and
// leaves what it made standing; one whose member left the network leaves nothing.
func (self *AclState) resolveMaker(sidecarId Id, nowMs int64) aclResolved {
	subject := AclSidecarSubject(sidecarId)
	resolved := self.resolve(&subject, nowMs)
	if resolved.sidecar != nil && resolved.sidecar.valid && !resolved.sidecar.memberGone {
		resolved.deny = 0
	}
	return resolved
}

// The hard deny the state shows for a sidecar at nowMs, or zero.
func (self *aclSidecarState) hardDeny(nowMs int64) AclReason {
	if !self.valid || self.memberGone {
		return AclReasonUnadmitted
	}
	return self.standingDeny(nowMs)
}

// What ended or stopped an admission at nowMs, or zero. It takes the row's shape as judged by the caller.
func (self *aclSidecarState) standingDeny(nowMs int64) AclReason {
	switch {
	case self.revoked:
		return AclReasonRevoked
	case self.notAfterMs != 0 && self.notAfterMs <= nowMs:
		return AclReasonExpired
	case self.parked:
		return AclReasonParked
	case self.suspended:
		return AclReasonSuspended
	}
	return 0
}

// The hard deny a check of the log goes by. Every reader of one log must judge it alike, so a Suspend of the sidecar's
// person counts there as the config counts it, from team_roles on (ConfigState.signingSidecar); an access asks hardDeny.
func (self *AclState) logDeny(sidecar *aclSidecarState, nowMs int64) AclReason {
	reason := sidecar.hardDeny(nowMs)
	if reason == AclReasonSuspended && !self.logSuspended(sidecar) {
		return 0
	}
	return reason
}

// Whether a check of the log takes the sidecar for suspended: see logDeny.
func (self *AclState) logSuspended(sidecar *aclSidecarState) bool {
	return sidecar.suspended && (!sidecar.personSuspended || self.logCountsPersons())
}

// Whether a check of a log, the network's own or one that its members sign, stops a sidecar for its person's Suspend.
func (self *AclState) logCountsPersons() bool {
	view, tells := self.view.(aclRecordedFeatureView)
	return tells && view.recordedFeatureOn(AuthFeatureTeamRoles)
}

// Whether a Suspend that is still active, from at or before position, stopped the row's sidecar for a check of a log
// (logSuspended).
func (self *AclState) logSuspendedSince(row *bridge.SidecarRow, position uint64) bool {
	itself, person := configRowSuspended(recordIdOf(row.GetSidecarId()), row, func(subjectId Id) bool {
		return slices.ContainsFunc(self.rows.GetSuspensions(), func(suspension *protocol.AclSuspension) bool {
			return bytes.Equal(suspension.GetSubject(), subjectId.Bytes()) && suspension.GetAt() <= position
		})
	})
	return itself || person && self.logCountsPersons()
}

// What a view says of the features the log's checks go by (ConfigState.recordedFeatureOn).
type aclRecordedFeatureView interface {
	recordedFeatureOn(feature AuthFeature) bool
}

// The sidecar as the count of who holds a repo's keys takes it (repoHolders): a Suspend of its person leaves the count,
// and the config group's leaves, as they were, and so no key is drawn again for it. No gate hands such a device a key or
// a file meanwhile, and at the Unsuspend it reads on at once.
func (self *aclSidecarState) asKeyHolder() *aclSidecarState {
	if !self.personSuspended {
		return self
	}
	holder := *self
	holder.suspended, holder.keyHolder = false, true
	return &holder
}

// Whether a subject that is no indexed sidecar holds an atom.
func (self *AclState) holdsAtom(resolved *aclResolved, atomIndex int32) bool {
	if atomIndex <= int32(aclAutogroupMax) {
		return resolved.autogroups&(1<<uint32(atomIndex)) != 0
	}
	if slices.Contains(resolved.idAtoms, atomIndex) || slices.Contains(resolved.memberAtoms, atomIndex) ||
		slices.Contains(resolved.principalAtoms, atomIndex) {
		return true
	}
	if resolved.subject.Kind == AclSubjectClient {
		for _, role := range resolved.subject.Roles {
			if slices.Contains(self.roleAtoms[role], atomIndex) {
				return true
			}
		}
	}
	return false
}

// Whether the subject is in the rule's src.
func (self *AclState) inSrc(resolved *aclResolved, rule *aclRule) bool {
	if resolved.sidecar != nil {
		return resolved.sidecar.srcRules.has(rule.index)
	}
	for _, atomIndex := range rule.srcAtoms {
		if self.holdsAtom(resolved, atomIndex) {
			return true
		}
	}
	return false
}

// Whether the rule's subject targets name the destination for this source: an atom it holds, its id, or
// autogroup:self where the two share an owner or sponsor (§8.4). A dial reaches what they name.
func (self *AclState) targetsSubject(source *aclResolved, destination *aclResolved, rule *aclRule) bool {
	if rule.selfTarget && source.hasOwner && destination.hasOwner && source.owner == destination.owner {
		return true
	}
	if destination.sidecar != nil {
		if rule.allows(protocol.AclAction_ACL_ACTION_DIAL) {
			return destination.sidecar.dialRules.has(rule.index)
		}
		return self.sidecarIsSubjectTarget(destination.sidecar, rule)
	}
	for _, atomIndex := range rule.atomTargets {
		if self.holdsAtom(destination, atomIndex) {
			return true
		}
	}
	switch destination.subject.Kind {
	case AclSubjectClient:
		return slices.Contains(rule.clientTargets, destination.subject.Id)
	case AclSubjectRemote:
		return slices.Contains(rule.networkTargets, destination.subject.Id)
	}
	return false
}

// Whether a route rule's via subjects name the via for this source (QD-764): its via targets, an atom the via holds,
// its id or autogroup:self where the two share an owner or sponsor, or for a rule that names no via the advertisers
// whose route rows name it (QD-004's second half). A route reaches what they name.
func (self *AclState) viaSubject(source *aclResolved, via *aclResolved, rule *aclRule) bool {
	if rule.viaSelf && source.hasOwner && via.hasOwner && source.owner == via.owner {
		return true
	}
	if via.sidecar != nil {
		if rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) {
			return via.sidecar.viaRules.has(rule.index)
		}
		return self.sidecarIsVia(via.sidecar, rule)
	}
	for _, atomIndex := range rule.viaAtoms {
		if self.holdsAtom(via, atomIndex) {
			return true
		}
	}
	switch via.subject.Kind {
	case AclSubjectClient:
		return slices.Contains(rule.viaClients, via.subject.Id)
	case AclSubjectRemote:
		return slices.Contains(rule.viaNetworks, via.subject.Id)
	}
	return false
}

// Whether a rule takes one of actions from the source to the destination: a dial to what its targets name, a route
// through what its via subjects name (§8.10's reach).
func (self *AclState) reachesSubject(source *aclResolved, destination *aclResolved, rule *aclRule, actions uint32) bool {
	if actions&(1<<uint32(protocol.AclAction_ACL_ACTION_DIAL)) != 0 && rule.allows(protocol.AclAction_ACL_ACTION_DIAL) &&
		self.targetsSubject(source, destination, rule) {
		return true
	}
	return actions&(1<<uint32(protocol.AclAction_ACL_ACTION_ROUTE)) != 0 && rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) &&
		self.viaSubject(source, destination, rule)
}

// Whether the destination sidecar holds, at nowMs, a listen grant on a socket the dial rule names.
func (self *AclState) listensOn(destination *aclResolved, dialRule *aclRule, nowMs int64) bool {
	overlaps := self.listenOverlaps[dialRule.index]
	if destination.sidecar == nil || overlaps == nil {
		return false
	}
	for w, word := range overlaps {
		word &= destination.sidecar.listenRules[w]
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			if self.rules[w*64+bit].activeAt(nowMs) {
				return true
			}
		}
	}
	return false
}

// The first rule in force allowing one of actions from source to destination that accept, when not nil, also
// takes, sockets expanding to their listeners when asked. accept is the client's narrowing: AclEngine's ports.
func (self *AclState) findSubjectRule(source *aclResolved, destination *aclResolved, nowMs int64, actions uint32,
	accept func(rule *aclRule) bool, expandSockets bool) *aclRule {
	return self.nextSubjectRule(source, destination, nowMs, actions, accept, expandSockets, 0)
}

// findSubjectRule's search from the rule index from on, so an enumerator (acl_reach.go) visits every rule the search
// takes, in index order, and finds none exactly where findSubjectRule finds none.
func (self *AclState) nextSubjectRule(source *aclResolved, destination *aclResolved, nowMs int64, actions uint32,
	accept func(rule *aclRule) bool, expandSockets bool, from int32) *aclRule {
	for w := int(from >> 6); w < self.ruleWordCount; w += 1 {
		var word uint64
		for action := protocol.AclAction_ACL_ACTION_DIAL; action <= aclActionMax; action += 1 {
			if actions&(1<<uint32(action)) != 0 {
				word |= self.actionRules[action][w]
			}
		}
		if w == int(from>>6) {
			word &= ^uint64(0) << (uint32(from) & 63)
		}
		if source.sidecar != nil {
			word &= source.sidecar.sourceRules(w, actions)
		}
		if destination.sidecar != nil {
			candidates := uint64(0)
			if actions&(1<<uint32(protocol.AclAction_ACL_ACTION_DIAL)) != 0 {
				candidates |= destination.sidecar.dialRules[w] | self.selfDialRules[w]
				if expandSockets {
					candidates |= self.socketDialRules[w]
				}
			}
			if actions&(1<<uint32(protocol.AclAction_ACL_ACTION_ROUTE)) != 0 {
				candidates |= destination.sidecar.viaRules[w] | self.selfViaRules[w]
			}
			word &= candidates
		}
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			rule := &self.rules[w*64+bit]
			if !rule.activeAt(nowMs) || (accept != nil && !accept(rule)) {
				continue
			}
			if source.sidecar == nil && !self.inSrc(source, rule) {
				continue
			}
			if self.reachesSubject(source, destination, rule, actions) {
				return rule
			}
			if expandSockets && self.socketDialRules.has(rule.index) && self.listensOn(destination, rule, nowMs) {
				return rule
			}
		}
	}
	return nil
}

// reach(a, b) for §8.10's contract rule: an active dial grant from a to b, a socket dial expanding to the
// subjects that listen on it, a route grant whose via subjects name b: its via, or with none the
// advertisers of the approved routes that name it (QD-764), or a listener grant whose selector names b
// (DESIGN-COMPUTE §26.7; acl_compute_listeners.go). Ports are not read: the contract gate is who talks to whom, and
// the endpoints check ports, b's hook a listener grant's against its listed set.
func (self *AclState) Reach(source AclSubject, destination AclSubject, now time.Time) AclDecision {
	nowMs := now.UnixMilli()
	sourceResolved := self.resolve(&source, nowMs)
	if sourceResolved.deny != 0 {
		return aclDeny(sourceResolved.deny)
	}
	destinationResolved := self.resolve(&destination, nowMs)
	if destinationResolved.deny != 0 {
		return aclDeny(destinationResolved.deny)
	}
	if rule := self.findSubjectRule(&sourceResolved, &destinationResolved, nowMs, aclReachActions, nil, true); rule != nil {
		return aclAllowRule(rule)
	}
	if rule := self.listenerRuleReaching(&sourceResolved, &destinationResolved, nowMs); rule != nil {
		return aclAllowRule(rule)
	}
	return aclDeny(AclReasonNoGrant)
}

// Whether source may dial destination: a dial grant naming the destination. The rule's ports are the
// destination's to check (AclEngine.AllowInbound), since rows carry only whether it limits them.
func (self *AclState) MayDial(source AclSubject, destination AclSubject, now time.Time) AclDecision {
	return self.mayDial(source, destination, now.UnixMilli(), nil)
}

// MayDial with a client's narrowing of each candidate rule.
func (self *AclState) mayDial(source AclSubject, destination AclSubject, nowMs int64, accept func(rule *aclRule) bool) AclDecision {
	sourceResolved := self.resolve(&source, nowMs)
	if sourceResolved.deny != 0 {
		return aclDeny(sourceResolved.deny)
	}
	destinationResolved := self.resolve(&destination, nowMs)
	if destinationResolved.deny != 0 {
		return aclDeny(destinationResolved.deny)
	}
	dial := uint32(1) << uint32(protocol.AclAction_ACL_ACTION_DIAL)
	if rule := self.findSubjectRule(&sourceResolved, &destinationResolved, nowMs, dial, accept, false); rule != nil {
		return aclAllowRule(rule)
	}
	return aclDeny(AclReasonNoGrant)
}

// The first rule in force allowing the action whose src holds the subject and whose resource targets pass
// match.
func (self *AclState) findResourceRule(resolved *aclResolved, nowMs int64, action protocol.AclAction, match func(rule *aclRule) bool) *aclRule {
	return self.nextResourceRule(resolved, nowMs, action, match, 0)
}

// findResourceRule's search from the rule index from on, for the enumerators as nextSubjectRule is.
func (self *AclState) nextResourceRule(resolved *aclResolved, nowMs int64, action protocol.AclAction, match func(rule *aclRule) bool,
	from int32) *aclRule {
	actionRules := self.actionRules[action]
	for w := int(from >> 6); w < self.ruleWordCount; w += 1 {
		word := actionRules[w]
		if w == int(from>>6) {
			word &= ^uint64(0) << (uint32(from) & 63)
		}
		if resolved.sidecar != nil {
			word &= resolved.sidecar.sourceRules(w, 1<<uint32(action))
		}
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			rule := &self.rules[w*64+bit]
			if !rule.activeAt(nowMs) || (resolved.sidecar == nil && !self.inSrc(resolved, rule)) {
				continue
			}
			if match(rule) {
				return rule
			}
		}
	}
	return nil
}

// A resource check's answer for a resolved subject.
func (self *AclState) resourceDecision(subject AclSubject, nowMs int64, action protocol.AclAction, match func(rule *aclRule) bool) AclDecision {
	resolved := self.resolve(&subject, nowMs)
	return self.resolvedResourceDecision(&resolved, nowMs, action, match)
}

// resourceDecision for a subject already resolved.
func (self *AclState) resolvedResourceDecision(resolved *aclResolved, nowMs int64, action protocol.AclAction, match func(rule *aclRule) bool) AclDecision {
	if resolved.deny != 0 {
		return aclDeny(resolved.deny)
	}
	if rule := self.findResourceRule(resolved, nowMs, action, match); rule != nil {
		if resolved.sidecar != nil {
			decision := aclAllowRule(rule)
			decision.SubjectExpires = resolved.sidecar.notAfterMs
			return decision
		}
		return aclAllowRule(rule)
	}
	return aclDeny(AclReasonNoGrant)
}

// Whether the subject may dial an application socket by its token path, as sockets checks a Find (§9.10).
func (self *AclState) MayDialSocket(subject AclSubject, nameToken []byte, now time.Time) AclDecision {
	return self.resourceDecision(subject, now.UnixMilli(), protocol.AclAction_ACL_ACTION_DIAL, func(rule *aclRule) bool {
		for i := range rule.sockets {
			if rule.sockets[i].covers(nameToken) {
				return true
			}
		}
		return false
	})
}

// Whether the subject may listen on a socket: an application one by token path, or a tls/ or smtp/ name
// in clear against public_name, where a last segment of * takes every name below its prefix
// (acl-policy-small-readings #1). A publish also needs MayPublish on the host (§8.6). A browser's device listens on
// smtp/25/mx and on nothing else, whatever a rule or a grant says (owner decisions 1150 and 1440).
func (self *AclState) MayListen(subject AclSubject, socket AclSocketName, now time.Time) AclDecision {
	nowMs := now.UnixMilli()
	resolved := self.resolvePublisher(&subject, nowMs)
	if resolved.deny == 0 && resolved.sidecar != nil &&
		resolved.sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_BROWSER) &&
		(len(socket.NameToken) != 0 || socket.PublicName != aclMailReceiverName) {
		return aclDeny(AclReasonNoGrant)
	}
	return self.resolvedResourceDecision(&resolved, nowMs, protocol.AclAction_ACL_ACTION_LISTEN, func(rule *aclRule) bool {
		if 0 < len(socket.NameToken) {
			for i := range rule.sockets {
				if rule.sockets[i].covers(socket.NameToken) {
					return true
				}
			}
			return false
		}
		for _, pattern := range rule.publicNames {
			if strings.Contains(pattern, "/") && aclPublicSocketCovers(pattern, socket.PublicName) {
				return true
			}
		}
		return false
	})
}

// Whether the subject may route to an address via a subject: a route grant whose via subjects hold the via, its
// AclRule.via or, where it names none, the advertisers whose approved routes name it (QD-764). Its
// autogroup:internet takes a public address and its prefixes the rest, through those vias alone: rows carry no
// prefix, so here every route rule takes every address through its own vias, and the rule's prefixes and ports
// are the client's to check (AclEngine.AllowRoute). A route rule that names no via reaches nothing before an
// approved route names it.
func (self *AclState) MayRoute(source AclSubject, address netip.Addr, via AclSubject, now time.Time) AclDecision {
	return self.mayRoute(source, address, via, now.UnixMilli(), nil)
}

// MayRoute with a client's narrowing of each candidate rule.
func (self *AclState) mayRoute(source AclSubject, address netip.Addr, via AclSubject, nowMs int64, accept func(rule *aclRule) bool) AclDecision {
	sourceResolved := self.resolve(&source, nowMs)
	if sourceResolved.deny != 0 {
		return aclDeny(sourceResolved.deny)
	}
	viaResolved := self.resolve(&via, nowMs)
	if viaResolved.deny != 0 {
		return aclDeny(viaResolved.deny)
	}
	rule := self.findResourceRule(&sourceResolved, nowMs, protocol.AclAction_ACL_ACTION_ROUTE, func(rule *aclRule) bool {
		if accept != nil && !accept(rule) {
			return false
		}
		return self.routeTakes(&sourceResolved, &viaResolved, rule)
	})
	if rule != nil {
		return aclAllowRule(rule)
	}
	return aclDeny(AclReasonNoGrant)
}

// Whether a route rule in force from the source takes a route through a via, to any address: its via subjects hold it
// (viaSubject), so an autogroup:internet rule that names a via takes a public address through that via alone, and one
// that names none through its advertisers alone (QD-764). Rows hold no prefix, so they cannot tell a rule's private
// destinations from its public ones: AclEngine.AllowRoute does, from AclLocalPolicy. MayRoute and the enumerators
// (acl_reach.go) decide by this one test.
func (self *AclState) routeTakes(source *aclResolved, via *aclResolved, rule *aclRule) bool {
	return self.viaSubject(source, via, rule)
}

// Whether an address is a public destination, which autogroup:internet takes (§8.4).
func aclAddressPublic(address netip.Addr) bool {
	return address.IsValid() && address.IsGlobalUnicast() && !address.IsPrivate()
}

// Whether a cidr takes an address, 0.0.0.0/0 and ::/0 leaving out loopback and link-local (§8.4).
func aclCidrCovers(cidr netip.Prefix, address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	if cidr.Bits() == 0 && (address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast()) {
		return false
	}
	return cidr.Contains(address)
}

// Whether the subject may publish a dns host (§8.4's dns:<host>): a publish grant whose public_name, a host
// with its glob kept (plan-ACL-small-readings #10), takes it label by label. The decision's rule carries
// the grant's audience, app_mode and pin, which the listener's front enforces (§8.10).
func (self *AclState) MayPublish(subject AclSubject, host string, now time.Time) AclDecision {
	nowMs := now.UnixMilli()
	resolved := self.resolvePublisher(&subject, nowMs)
	return self.resolvedResourceDecision(&resolved, nowMs, protocol.AclAction_ACL_ACTION_PUBLISH, func(rule *aclRule) bool {
		for _, pattern := range rule.publicNames {
			if !strings.Contains(pattern, "/") && aclDnsHostCovers(pattern, host) {
				return true
			}
		}
		return false
	})
}

// Whether the subject may send mail: a send grant with mail_send, all a server sees of mail:<alias>
// (D-ACL-12). Aliases are the client's to check.
func (self *AclState) MaySend(subject AclSubject, now time.Time) AclDecision {
	return self.resourceDecision(subject, now.UnixMilli(), protocol.AclAction_ACL_ACTION_SEND, func(rule *aclRule) bool {
		return rule.mailSend
	})
}

// Whether a tls/ or smtp/ pattern takes a name segment by segment, * within a segment, and a last segment
// of * every name strictly below its prefix. Neither string is copied.
func aclPublicSocketCovers(pattern string, name string) bool {
	if name == "" || strings.Contains(name, "*") {
		return false
	}
	for {
		patternSegment, patternRest, patternMore := strings.Cut(pattern, "/")
		nameSegment, nameRest, nameMore := strings.Cut(name, "/")
		if !patternMore && patternSegment == "*" {
			return nameSegment != ""
		}
		if !aclGlobMatches(patternSegment, nameSegment) {
			return false
		}
		if !patternMore || !nameMore {
			return patternMore == nameMore
		}
		pattern = patternRest
		name = nameRest
	}
}

// Whether a dns pattern takes a host label by label, a bare * every host. Neither string is copied.
func aclDnsHostCovers(pattern string, host string) bool {
	if host == "" || strings.Contains(host, "*") {
		return false
	}
	if pattern == "*" {
		return true
	}
	for {
		patternLabel, patternRest, patternMore := strings.Cut(pattern, ".")
		hostLabel, hostRest, hostMore := strings.Cut(host, ".")
		if !aclGlobMatches(patternLabel, hostLabel) {
			return false
		}
		if !patternMore || !hostMore {
			return patternMore == hostMore
		}
		pattern = patternRest
		host = hostRest
	}
}
