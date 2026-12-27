// AclState: the immutable acl part of §7.9's S(n), built once per position from that state's AclRows and
// a view of its admissions, so a gate or a client checks without a lock and without allocating. Ids map to
// dense ints, and the sets a check intersects are bitsets over the rows' rules: which rules each atom and
// each sidecar is in the src of, which rules reach each sidecar as a destination, and which rules each
// action, each repo and each socket kind holds. A check intersects a few of these and then reads each
// candidate rule's expiry against now, so a rule's expiry takes effect at exactly its time with no rebuild.
//
// The rows carry the target forms ACL-M2-04's compile writes (acl-m2-02-state-readings #2): an atom,
// autogroup:self and autogroup:internet among them; a sidecar, a client no binding names or another
// network; a repo by id, or by sixteen zero bytes for every general or record repo (evs:*, a bare *); one
// socket's token paths, each t_1 || ... || t_n of 16-byte segments (§9.4), or with socket_prefix every
// name strictly below one, no token meaning every application socket; a tls/ or smtp/ name or a dns host,
// glob kept, in public_name; mail_send. A bare * compiles to several of these. A route rule's via subjects
// ride AclRule.via, apart from its targets, which a dial reaches (QD-764): an atom, autogroup:self, a sidecar,
// a client or another network; and a route rule that names none takes as its via subjects the advertisers
// whose BridgeRows route rows name it (QD-004's second half), so it reaches nothing before an approved route
// names it. Rows carry no ports and no CIDRs, only whether a rule limits ports
// (plan-BRIDGE-gate-row-prefixes #1): a gate decides who reaches whom, and a client's AclEngine checks ports
// and addresses from AclLocalPolicy.
//
// Malformed rows refuse to build: an atom or id of the wrong size, a duplicate atom or repo, a target with
// two kinds set. A target with no kind this code knows, from a later format, matches nothing, and so does
// an action value it does not know, so an older reader never allows what it cannot read.
//
// The config repo's row is the state's own (QD-719). §7.9's bootstrap creates the config repo and no RepoCreate
// ever files it, so no rows hold an AclRepo for it: where the rows hold none, the state adds
// AclRepo{repo_id: Genesis.config_repo_id, kind: config}, with no owner, no admins and no access log, so §8.5's
// config kind default answers it alike in every reader, gate and api, each of which holds the Genesis. The
// rows' bytes do not change, and Rows answers the rows as they came. Rows that give the Genesis's config repo
// another kind refuse to build, and with the row standing a RepoCreate of that id is a second one, so no
// statement moves the config onto another kind's rules. A view with no Genesis, a test's, gets no such row.
//
// The added row's holders_shrunk_at is 0: the config's key holders have not shrunk while the rows hold none of
// its row, since TEAM adds the row to the rows at the first entry that shrinks them, with that entry's position,
// and advances it there afterwards like any repo's (QD-762). Rows that hold it keep their own.
//
// Safe for concurrent use once built.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why NewAclState refused, wrapped with the field.
var ErrAclRowsInvalid = errors.New("invalid acl rows")

// §8.8's bound on a projection's atoms, a format constant that every reader holds alike.
const aclRowsMaxAtomCount = 4096

// §9.4's token per socket name segment.
const aclSocketTokenByteCount = 16

// The highest AclAction value this code reads, DESIGN-COMPUTE §16.2's attach; a higher one matches nothing.
const aclActionMax = protocol.AclAction_ACL_ACTION_ATTACH

// The actions a dial or route reach reads (§8.10's contract rule).
const aclReachActions = 1<<uint32(protocol.AclAction_ACL_ACTION_DIAL) | 1<<uint32(protocol.AclAction_ACL_ACTION_ROUTE)

// The actions that grant something on an evs repo.
const aclEvsActions = 1<<uint32(protocol.AclAction_ACL_ACTION_READ) | 1<<uint32(protocol.AclAction_ACL_ACTION_WRITE) |
	1<<uint32(protocol.AclAction_ACL_ACTION_ADMIN) | 1<<uint32(protocol.AclAction_ACL_ACTION_DEPOSIT)

// A set of a state's rules, one bit per rule index.
type aclBits []uint64

// Whether the rule is in the set.
func (self aclBits) has(index int32) bool {
	return self[index>>6]&(1<<(uint32(index)&63)) != 0
}

// Puts the rule in the set.
func (self aclBits) set(index int32) {
	self[index>>6] |= 1 << (uint32(index) & 63)
}

// Takes the rule out of the set.
func (self aclBits) clear(index int32) {
	self[index>>6] &^= 1 << (uint32(index) & 63)
}

// Adds every rule of other.
func (self aclBits) union(other aclBits) {
	for i := range self {
		self[i] |= other[i]
	}
}

// One socket target: alternative token paths for one name, or with prefix every name strictly below each.
type aclSocketTarget struct {
	tokenPaths [][]byte
	prefix     bool
}

// Whether the target holds the token path of one socket.
func (self *aclSocketTarget) covers(nameToken []byte) bool {
	if len(nameToken) == 0 || len(nameToken)%aclSocketTokenByteCount != 0 {
		return false
	}
	if self.prefix && len(self.tokenPaths) == 0 {
		return true
	}
	for _, tokenPath := range self.tokenPaths {
		if self.prefix {
			if len(tokenPath) < len(nameToken) && bytes.HasPrefix(nameToken, tokenPath) {
				return true
			}
		} else if bytes.Equal(tokenPath, nameToken) {
			return true
		}
	}
	return false
}

// Whether some socket name is in both targets: a socket dial grant reaches a listener there (§8.10).
func (self *aclSocketTarget) overlaps(other *aclSocketTarget) bool {
	if (self.prefix && len(self.tokenPaths) == 0) || (other.prefix && len(other.tokenPaths) == 0) {
		return true
	}
	for _, a := range self.tokenPaths {
		for _, b := range other.tokenPaths {
			switch {
			case self.prefix && other.prefix:
				if bytes.HasPrefix(a, b) || bytes.HasPrefix(b, a) {
					return true
				}
			case self.prefix:
				if len(a) < len(b) && bytes.HasPrefix(b, a) {
					return true
				}
			case other.prefix:
				if len(b) < len(a) && bytes.HasPrefix(a, b) {
					return true
				}
			default:
				if bytes.Equal(a, b) {
					return true
				}
			}
		}
	}
	return false
}

// Whether some target of one list overlaps some target of the other.
func aclSocketTargetsOverlap(sockets []aclSocketTarget, otherSockets []aclSocketTarget) bool {
	for i := range sockets {
		for j := range otherSockets {
			if sockets[i].overlaps(&otherSockets[j]) {
				return true
			}
		}
	}
	return false
}

// One rule of the rows, classified once.
type aclRule struct {
	row   *protocol.AclRule
	index int32
	// false for an activated grant whose requests rule the rows no longer hold (FS-14)
	enabled bool
	// one that the mail enclave's designation makes, in no row: no statement names it (config_enclave_mail.go)
	mailEnclave bool
	// a share grant's asker (AclRule.maker_sidecar_id), and that its member is no admin of the network now, which pauses
	// the grant (judgeShareMakers); the zero id for every other rule
	makerId   Id
	makerGone bool
	// ms since the epoch; 0 none
	expiresMs int64
	// a bit per AclAction value
	actions uint32
	// sorted atom indexes
	srcAtoms []int32
	// subject targets
	atomTargets    []int32
	selfTarget     bool
	internetTarget bool
	sidecarTargets []Id
	clientTargets  []Id
	networkTargets []Id
	// via subjects, a route rule's (AclRule.via, QD-764): viaNamed whether the rule names any; one that names none takes
	// the advertisers whose route rows name it (QD-004's second half), held in viaSidecars
	viaNamed    bool
	viaAtoms    []int32
	viaSelf     bool
	viaSidecars []Id
	viaClients  []Id
	viaNetworks []Id
	// resource targets
	repoTargets  []Id
	repoWildcard bool
	// the kinds whose every repo the rule names, evs:kind:agent's (QD-1433)
	repoKindTargets []protocol.RepoKind
	sockets         []aclSocketTarget
	publicNames     []string
	mailSend        bool
	// the rule's ip field names ports, which the rows do not carry (plan-BRIDGE-gate-row-prefixes #1)
	portsLimited bool
}

// Whether the rule holds the action.
func (self *aclRule) allows(action protocol.AclAction) bool {
	return self.actions&(1<<uint32(action)) != 0
}

// Whether the rule is in force at nowMs: it stands, and a share's asker is still an admin.
func (self *aclRule) activeAt(nowMs int64) bool {
	return !self.makerGone && self.standsAt(nowMs)
}

// Whether the rule has not ended at nowMs: neither revoked nor expired, an expiry taking effect at exactly its time
// (§8.6's rows(t)). A share's grant that stands while its asker is no admin is in force again once that person is one.
func (self *aclRule) standsAt(nowMs int64) bool {
	return self.enabled && (self.expiresMs == 0 || nowMs < self.expiresMs)
}

// Whether the rule names the atom in its src.
func (self *aclRule) hasSrcAtom(atomIndex int32) bool {
	_, found := slices.BinarySearch(self.srcAtoms, atomIndex)
	return found
}

// D-ACL-29's class: an untagged, non-ephemeral admission carrying capability bit 5, a Community island's admission of a
// member device it is paired with (§7.9's pair row). It takes its member's atoms for reach rules alone, dial, route,
// ssh and listener: (whose grants compile into dial rows), and no kind default, grant, share, deposit or evs right; it
// consents, signs and writes heads for no one; and once a store indexer's designation stands (§7.9's retire row) it is
// no admission at all. acl_subject.go's classes are acl_eval.go's (CACL-M14-01's), so this one is declared here.
const AclSubjectClassPaired AclSubjectClass = AclSubjectClassOther + 1

// The actions a paired device's rules may hold: a rule holding any other is none of its rules, so a rule that mixes
// reach with a read, a send or a publish gives it nothing (the closed direction). With no document the head's one rule
// for a member's devices is such a mix, I-10's disclosed allow-all, and D-ACL-29 gives a paired device its reach: a
// search for a dial or a route alone finds it (impliedReachRules), and no other search does.
const aclPairedActions = uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_DIAL) |
	uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_ROUTE) |
	uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_SSH)

// Whether the rule is one a paired device may be in the src of: reach actions alone.
func (self *aclRule) pairedReach() bool {
	return self.actions != 0 && self.actions&^aclPairedActions == 0
}

// Whether local holds every dial and route rule a head wrote into these rows, and so their ports and prefixes: a local
// policy compiled from that head holds each of its rules (AclLocalPolicy.Rules), and one of another head lacks those
// that changed. An activated grant's are its own sealed detail's.
func (self *AclState) reachDetailHeld(local *AclLocalPolicy) bool {
	for index := range self.rules {
		rule := &self.rules[index]
		if rule.actions&aclReachActions != 0 && len(rule.row.GetSourceRuleId()) == 0 && local.Rule(rule.row.GetRuleId()) == nil {
			return false
		}
	}
	return true
}

// Whether the rule is one of the implicit document's that holds a dial or a route beside other actions, on rows with no
// document: never an activated grant, which a paired device takes none of.
func (self *AclState) impliedReach(rule *aclRule) bool {
	return !self.HasDocument() && rule.enabled && len(rule.row.GetSourceRuleId()) == 0 &&
		rule.actions&aclReachActions != 0 && !rule.pairedReach()
}

// Word w of the rules the sidecar is in the src of for a search of actions: srcRules', and for a paired device's dial or
// route impliedReachRules' too.
func (self *aclSidecarState) sourceRules(w int, actions uint32) uint64 {
	word := self.srcRules[w]
	if self.impliedReachRules != nil && actions&^aclReachActions == 0 {
		word |= self.impliedReachRules[w]
	}
	return word
}

// What a view that knows §7.9's Indexers answers of IndexerSet.store (ConfigState's, config_indexer.go): the subjects of
// the store designations that hold, unrevoked and unparked, which this state's suspensions then judge. A view that
// does not answer holds no store indexer.
type aclStoreIndexerView interface {
	aclStoreIndexerSubjects() []Id
}

// One indexed sidecar: its admission classed, and the rule sets a check intersects.
type aclSidecarState struct {
	id    Id
	facts *AclSidecar
	class AclSubjectClass
	// an ordinary admission names a member or tags. An agents' incarnation names both and can hold a vault separately.
	valid     bool
	revoked   bool
	parked    bool
	suspended bool
	// suspended, and by its person's Suspend alone (configRowSuspended), which the log's own checks count from team_roles
	// on (logDeny) and the count of who holds a repo's keys never does (asKeyHolder)
	personSuspended bool
	// a copy that repoHolders judges, its person's Suspend left out (asKeyHolder)
	keyHolder  bool
	memberGone bool
	notAfterMs int64
	tagged     bool
	ephemeral  bool
	readOnly   bool
	// capability bit 5 on an untagged, non-ephemeral admission: AclSubjectClassPaired
	paired bool
	// a Go app's Delegation admitted it (acl_go_app.go), signed by this device
	goApp         bool
	goAppDeviceId Id
	// a paired row of a device that was a member device before (configFormerMemberDevice), whose signatures of then stand
	former   bool
	memberId Id
	// the one standing vault the agents' incarnation may use inside its signed interval (QD-1987)
	agentsVaultId Id
	// an agents' enclave that a publish grant of its own names (acl_enclave_publish.go); srcRules holds those alone
	publishes bool
	// the member that autogroup:self and approvers read: its member, or a tagged one's live sponsor
	owner      Id
	hasOwner   bool
	autogroups uint32
	// sorted atom indexes it holds
	atoms []int32
	// rules it is in the src of
	srcRules aclBits
	// for a paired device with no document, the implicit rules it takes for a dial or a route alone (impliedReach); nil
	// for any other
	impliedReachRules aclBits
	// dial rules whose subject targets name it
	dialRules aclBits
	// route rules whose via subjects name it: their via targets, or for a rule that names no via its advertisers
	viaRules aclBits
	// listen rules on token-path sockets it is in the src of
	listenRules aclBits
	// for an ephemeral sidecar, the rules §8.6's ceiling counts: those naming it directly
	ceilingRules aclBits
	// whether it writes config heads
	configWriter bool
	// §8.5's consent, from acl_consent.go's replay: whether a clause held, and the position it first did
	hasConsent  bool
	consentedAt uint64
	// what it was consented for until the network's store left it, oldest first: a later admission needs its own consent
	formerConsents []aclConsentSpan
}

// One indexed repo: its folded access log.
type aclRepoState struct {
	row      *protocol.AclRepo
	kind     protocol.RepoKind
	ownerId  Id
	deleted  bool
	admins   map[Id]bool
	revoked  map[Id]bool
	shares   []aclRepoShare
	grants   []aclRepoGrant
	consents map[Id]bool
}

// One EvsShare row, already judged: its signer a consented device of the owner and outside every cascade.
type aclRepoShare struct {
	row       *protocol.AclRepoShareRow
	subject   Id
	expiresMs int64
	valid     bool
}

// One RepoGrant row.
type aclRepoGrant struct {
	row       *protocol.AclRepoGrantRow
	subject   Id
	expiresMs int64
}

// The acl part of one state S(n).
type AclState struct {
	rows *protocol.AclRows
	view AclAuthView
	pin  *bridge.AuthPin

	// atom id to dense index: 1 to 14 are the autogroups by value, 0 is never used
	atomIndexes map[Id]int32
	atomCount   int32

	rules         []aclRule
	ruleWordCount int

	// by atom index: the rules whose src names it
	srcRulesByAtom []aclBits
	// by AclAction value: the rules allowing it
	actionRules []aclBits
	// dial rules with an autogroup:self target, and route rules with an autogroup:self via
	selfDialRules aclBits
	selfViaRules  aclBits
	// dial rules with a token-path socket target
	socketDialRules aclBits
	// by rule index, for a socket dial rule: the listen rules whose token-path sockets overlap its own
	listenOverlaps []aclBits
	// rules with an evs action on the wildcard repo target
	wildcardRepoRules aclBits
	// by repo: rules with an evs action naming it
	repoRules map[Id]aclBits
	// by repo kind: rules with an evs action naming every repo of it, evs:kind:agent's, which a repo of the kind takes
	// from its creation on, between bases included (QD-1433)
	kindRepoRules map[protocol.RepoKind]aclBits
	// the tag:mail kind default's compiled rules (aclKindRuleId), whose sources are the network's mail indexers. A base
	// names the repos that stood at its fold; the default is every such repo's from its creation on (addMailIndexerRights)
	mailIndexerRules aclBits

	sidecarIndexes map[Id]int32
	sidecars       []aclSidecarState

	// by member: the atoms whose member_ids name it, user and group atoms
	memberAtoms    map[Id][]int32
	clientAtoms    map[Id][]int32
	networkAtoms   map[Id][]int32
	roleAtoms      map[string][]int32
	principalAtoms map[string][]int32

	repos map[Id]*aclRepoState
	// the earliest live vault of each owner, shared by record routing and the EVS rights table
	memberVaultIds map[Id]Id
	// the Genesis's config repo, zero for a view with no Genesis
	configRepoId Id

	// subjects an active Suspend names (plan-ACL-folded-grant-state #1)
	suspended map[Id]bool

	// whether a store indexer's designation stands (§7.9's retire row): a paired device's admission then grants nothing
	storeIndexerStands bool

	// the tag of the enclave that receives the network's mail, zero for none (config_enclave_mail.go)
	mailEnclaveTagId Id

	// whether AclRows.bridge is bytes no verifier folded: no route row names an advertiser, and every egress mode reads
	// as none (acl_reach.go), the closed direction
	bridgeMalformed bool

	// by rule index: DESIGN-COMPUTE §16.2's model_glob, compute_resource and listener targets (acl_compute_eval.go)
	computeTargets map[int32]*aclComputeRuleTargets
}

// A rows error naming its field. The field is the rows' own, never a name from a policy (I-13).
func aclRowsRefusal(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrAclRowsInvalid, fmt.Sprintf(format, a...))
}

// A 16-byte id from rows bytes.
func aclRowsId(idBytes []byte, field string) (Id, error) {
	id, err := IdFromBytes(idBytes)
	if err != nil {
		return Id{}, aclRowsRefusal("%s is not 16 bytes", field)
	}
	return id, nil
}

// Builds the acl part of the state view describes from its rows. The rows and the view must not change
// afterward; the state keeps both.
func NewAclState(rows *protocol.AclRows, view AclAuthView) (*AclState, error) {
	if rows == nil || view == nil {
		return nil, aclRowsRefusal("no rows or no view")
	}
	self := &AclState{
		rows:           rows,
		view:           view,
		pin:            view.Pin(),
		atomIndexes:    map[Id]int32{},
		repoRules:      map[Id]aclBits{},
		kindRepoRules:  map[protocol.RepoKind]aclBits{},
		sidecarIndexes: map[Id]int32{},
		memberAtoms:    map[Id][]int32{},
		clientAtoms:    map[Id][]int32{},
		networkAtoms:   map[Id][]int32{},
		roleAtoms:      map[string][]int32{},
		principalAtoms: map[string][]int32{},
		repos:          map[Id]*aclRepoState{},
		memberVaultIds: map[Id]Id{},
		suspended:      map[Id]bool{},
	}
	for autogroup := protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER; autogroup <= aclAutogroupMax; autogroup += 1 {
		self.atomIndexes[AclAutogroupAtom(autogroup)] = int32(autogroup)
	}
	self.atomCount = int32(aclAutogroupMax) + 1

	sidecarListedAtoms, err := self.indexAtoms()
	if err != nil {
		return nil, err
	}
	if err := self.indexRules(); err != nil {
		return nil, err
	}
	if err := self.indexSuspensions(); err != nil {
		return nil, err
	}
	self.indexStoreIndexer()
	if err := self.indexRepos(); err != nil {
		return nil, err
	}
	if err := self.indexConfigRepo(); err != nil {
		return nil, err
	}
	self.indexSidecars(sidecarListedAtoms)
	self.judgeShareMakers()
	self.replayConsent()
	self.indexAgentsVaults()
	self.indexEnclavePublishers()
	self.judgeShares()
	return self, nil
}

// Holds each share grant whose asker's member left the network or is no admin of it: a way in for another network stands
// on an admin who answers for it (§17.9; decision 1434). Who left does not come back as the same member, so that grant is
// over. Who is made an admin again answers for it again, and the grant goes on until its time ends or somebody ends the
// share, which revokes it in this state too. The asker's device being revoked alone changes nothing.
func (self *AclState) judgeShareMakers() {
	for i := range self.rules {
		rule := &self.rules[i]
		if rule.makerId == (Id{}) {
			continue
		}
		maker := self.sidecarState(rule.makerId)
		rule.makerGone = maker == nil || !aclSignerAdmin(maker)
	}
}

// The dense index of an atom, a new one for an atom first seen.
func (self *AclState) atomIndex(atom Id) int32 {
	if index, found := self.atomIndexes[atom]; found {
		return index
	}
	index := self.atomCount
	self.atomIndexes[atom] = index
	self.atomCount += 1
	return index
}

// Indexes the rows' atoms, and returns which atoms list each sidecar for indexSidecars.
func (self *AclState) indexAtoms() (map[Id][]int32, error) {
	if aclRowsMaxAtomCount < len(self.rows.GetAtoms()) {
		return nil, aclRowsRefusal("%d atoms, over %d", len(self.rows.GetAtoms()), aclRowsMaxAtomCount)
	}
	sidecarListedAtoms := map[Id][]int32{}
	for i, atomRow := range self.rows.GetAtoms() {
		atom, err := aclRowsId(atomRow.GetAtom(), fmt.Sprintf("atoms[%d].atom", i))
		if err != nil {
			return nil, err
		}
		if aclAtomHasAutogroupForm(atom) {
			return nil, aclRowsRefusal("atoms[%d] has an autogroup's form", i)
		}
		if _, found := self.atomIndexes[atom]; found {
			return nil, aclRowsRefusal("atoms[%d] repeats an atom", i)
		}
		index := self.atomIndex(atom)
		add := func(idBytesList [][]byte, field string, atomsByIds map[Id][]int32) error {
			for j, idBytes := range idBytesList {
				id, err := aclRowsId(idBytes, fmt.Sprintf("atoms[%d].%s[%d]", i, field, j))
				if err != nil {
					return err
				}
				atomsByIds[id] = append(atomsByIds[id], index)
			}
			return nil
		}
		if err := add(atomRow.GetMemberIds(), "member_ids", self.memberAtoms); err != nil {
			return nil, err
		}
		if err := add(atomRow.GetSidecarIds(), "sidecar_ids", sidecarListedAtoms); err != nil {
			return nil, err
		}
		if err := add(atomRow.GetClientIds(), "client_ids", self.clientAtoms); err != nil {
			return nil, err
		}
		if err := add(atomRow.GetNetworkIds(), "network_ids", self.networkAtoms); err != nil {
			return nil, err
		}
		// tag owners are CanApplyTag's, read from the row itself, and never make a subject's atoms
		for j, ownerBytes := range atomRow.GetTagOwnerMemberIds() {
			if _, err := aclRowsId(ownerBytes, fmt.Sprintf("atoms[%d].tag_owner_member_ids[%d]", i, j)); err != nil {
				return nil, err
			}
		}
		if role := atomRow.GetRole(); role != "" {
			self.roleAtoms[role] = append(self.roleAtoms[role], index)
		}
		if principal := atomRow.GetPrincipal(); principal != "" {
			self.principalAtoms[principal] = append(self.principalAtoms[principal], index)
		}
	}
	return sidecarListedAtoms, nil
}

// Indexes the rows' rules and the sets checks intersect.
func (self *AclState) indexRules() error {
	requestRuleIds := map[string]bool{}
	for _, request := range self.rows.GetRequests() {
		requestRuleIds[string(request.GetRuleId())] = true
	}
	requestRuleIds[string(aclAssistantRequestId)] = true
	rowRules := self.rows.GetRules()
	filedCount := len(rowRules)
	rowRules = append(slices.Clip(rowRules), self.mailEnclaveRules()...)
	self.rules = make([]aclRule, len(rowRules))
	self.ruleWordCount = (len(rowRules) + 63) / 64
	for i, row := range rowRules {
		rule := &self.rules[i]
		rule.row = row
		rule.index = int32(i)
		rule.mailEnclave = filedCount <= i
		rule.expiresMs = row.GetExpires()
		rule.enabled = len(row.GetSourceRuleId()) == 0 || requestRuleIds[string(row.GetSourceRuleId())]
		for _, action := range row.GetActions() {
			if protocol.AclAction_ACL_ACTION_UNSPECIFIED < protocol.AclAction(action) && protocol.AclAction(action) <= aclActionMax {
				rule.actions |= 1 << action
			}
		}
		for j, atomBytes := range row.GetSrcAtoms() {
			atom, err := aclRowsId(atomBytes, fmt.Sprintf("rules[%d].src_atoms[%d]", i, j))
			if err != nil {
				return err
			}
			rule.srcAtoms = append(rule.srcAtoms, self.atomIndex(atom))
		}
		slices.Sort(rule.srcAtoms)
		rule.srcAtoms = slices.Compact(rule.srcAtoms)
		for j, target := range row.GetTargets() {
			if err := self.classifyTarget(rule, target, fmt.Sprintf("rules[%d].targets[%d]", i, j)); err != nil {
				return err
			}
		}
		if err := self.classifyEnclaveShapes(rule, fmt.Sprintf("rules[%d]", i)); err != nil {
			return err
		}
		for j, via := range row.GetVia() {
			if err := self.classifyVia(rule, via, fmt.Sprintf("rules[%d].via[%d]", i, j)); err != nil {
				return err
			}
		}
		rule.portsLimited = row.GetPortsLimited()
		if makerBytes := row.GetMakerSidecarId(); len(makerBytes) != 0 {
			makerId, err := aclRowsId(makerBytes, fmt.Sprintf("rules[%d].maker_sidecar_id", i))
			if err != nil {
				return err
			}
			rule.makerId = makerId
		}
	}
	self.indexRouteAdvertisers()

	newBits := func() aclBits {
		return make(aclBits, self.ruleWordCount)
	}
	self.srcRulesByAtom = make([]aclBits, self.atomCount)
	for i := range self.srcRulesByAtom {
		self.srcRulesByAtom[i] = newBits()
	}
	self.actionRules = make([]aclBits, aclActionMax+1)
	for i := range self.actionRules {
		self.actionRules[i] = newBits()
	}
	self.selfDialRules = newBits()
	self.selfViaRules = newBits()
	self.socketDialRules = newBits()
	self.wildcardRepoRules = newBits()
	self.mailIndexerRules = newBits()
	mailReadRuleId, mailDepositRuleId := aclKindRuleId(aclMailIndexerReadRule), aclKindRuleId(aclMailIndexerDepositRule)
	for i := range self.rules {
		rule := &self.rules[i]
		if ruleId := rule.row.GetRuleId(); bytes.Equal(ruleId, mailReadRuleId.Bytes()) || bytes.Equal(ruleId, mailDepositRuleId.Bytes()) {
			self.mailIndexerRules.set(rule.index)
		}
		for _, atomIndex := range rule.srcAtoms {
			self.srcRulesByAtom[atomIndex].set(rule.index)
		}
		for action := protocol.AclAction_ACL_ACTION_DIAL; action <= aclActionMax; action += 1 {
			if rule.allows(action) {
				self.actionRules[action].set(rule.index)
			}
		}
		if rule.allows(protocol.AclAction_ACL_ACTION_DIAL) && rule.selfTarget {
			self.selfDialRules.set(rule.index)
		}
		if rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) && rule.viaSelf {
			self.selfViaRules.set(rule.index)
		}
		if rule.allows(protocol.AclAction_ACL_ACTION_DIAL) && 0 < len(rule.sockets) {
			self.socketDialRules.set(rule.index)
		}
		if rule.actions&aclEvsActions != 0 {
			if rule.repoWildcard {
				self.wildcardRepoRules.set(rule.index)
			}
			for _, repoId := range rule.repoTargets {
				repoRules, found := self.repoRules[repoId]
				if !found {
					repoRules = newBits()
					self.repoRules[repoId] = repoRules
				}
				repoRules.set(rule.index)
			}
			for _, kind := range rule.repoKindTargets {
				kindRules, found := self.kindRepoRules[kind]
				if !found {
					kindRules = newBits()
					self.kindRepoRules[kind] = kindRules
				}
				kindRules.set(rule.index)
			}
		}
	}
	// a socket dial grant reaches the subjects that listen on what it names (§8.10)
	self.listenOverlaps = make([]aclBits, len(self.rules))
	for i := range self.rules {
		dialRule := &self.rules[i]
		if !self.socketDialRules.has(dialRule.index) {
			continue
		}
		overlaps := newBits()
		for j := range self.rules {
			listenRule := &self.rules[j]
			if !listenRule.allows(protocol.AclAction_ACL_ACTION_LISTEN) {
				continue
			}
			if aclSocketTargetsOverlap(dialRule.sockets, listenRule.sockets) {
				overlaps.set(listenRule.index)
			}
		}
		self.listenOverlaps[dialRule.index] = overlaps
	}
	return nil
}

// Sorts one target into its rule, refusing one with two kinds set, or a repo kind no destination names, which no
// compile writes. One with none, from a later format, adds nothing.
func (self *AclState) classifyTarget(rule *aclRule, target *protocol.AclTarget, field string) error {
	kindCount := 0
	count := func(set bool) {
		if set {
			kindCount += 1
		}
	}
	count(len(target.GetAtom()) != 0)
	count(len(target.GetSidecarId()) != 0)
	count(len(target.GetNetworkId()) != 0)
	count(len(target.GetRepoId()) != 0)
	count(len(target.GetSocketTokens()) != 0 || target.GetSocketPrefix())
	count(target.GetPublicName() != "")
	count(target.GetMailSend())
	count(len(target.GetClientId()) != 0)
	count(target.GetRepoKind() != protocol.RepoKind_REPO_KIND_UNSPECIFIED)
	kindCount += aclComputeTargetKindCount(target)
	if 1 < kindCount {
		return aclRowsRefusal("%s sets %d kinds", field, kindCount)
	}
	if handled, err := self.classifyComputeTarget(rule, target, field); handled {
		return err
	}
	switch {
	case len(target.GetAtom()) != 0:
		atom, err := aclRowsId(target.GetAtom(), field+".atom")
		if err != nil {
			return err
		}
		switch autogroup, _ := aclAtomAutogroup(atom); autogroup {
		case protocol.AclAutogroup_ACL_AUTOGROUP_SELF:
			rule.selfTarget = true
		case protocol.AclAutogroup_ACL_AUTOGROUP_INTERNET:
			rule.internetTarget = true
		default:
			rule.atomTargets = append(rule.atomTargets, self.atomIndex(atom))
		}
	case len(target.GetSidecarId()) != 0:
		sidecarId, err := aclRowsId(target.GetSidecarId(), field+".sidecar_id")
		if err != nil {
			return err
		}
		rule.sidecarTargets = append(rule.sidecarTargets, sidecarId)
	case len(target.GetClientId()) != 0:
		clientId, err := aclRowsId(target.GetClientId(), field+".client_id")
		if err != nil {
			return err
		}
		rule.clientTargets = append(rule.clientTargets, clientId)
	case len(target.GetNetworkId()) != 0:
		networkId, err := aclRowsId(target.GetNetworkId(), field+".network_id")
		if err != nil {
			return err
		}
		rule.networkTargets = append(rule.networkTargets, networkId)
	case len(target.GetRepoId()) != 0:
		repoId, err := aclRowsId(target.GetRepoId(), field+".repo_id")
		if err != nil {
			return err
		}
		if repoId == (Id{}) {
			rule.repoWildcard = true
		} else {
			rule.repoTargets = append(rule.repoTargets, repoId)
		}
	case len(target.GetSocketTokens()) != 0 || target.GetSocketPrefix():
		socket := aclSocketTarget{prefix: target.GetSocketPrefix()}
		for j, tokenPath := range target.GetSocketTokens() {
			if len(tokenPath)%aclSocketTokenByteCount != 0 || (len(tokenPath) == 0 && !socket.prefix) {
				return aclRowsRefusal("%s.socket_tokens[%d] is no token path", field, j)
			}
			if 0 < len(tokenPath) {
				socket.tokenPaths = append(socket.tokenPaths, tokenPath)
			}
		}
		rule.sockets = append(rule.sockets, socket)
	case target.GetPublicName() != "":
		rule.publicNames = append(rule.publicNames, target.GetPublicName())
	case target.GetMailSend():
		rule.mailSend = true
	case target.GetRepoKind() != protocol.RepoKind_REPO_KIND_UNSPECIFIED:
		if aclDestinationRepoKindName(target.GetRepoKind()) == "" {
			return aclRowsRefusal("%s names a repo kind no destination names", field)
		}
		rule.repoKindTargets = append(rule.repoKindTargets, target.GetRepoKind())
	}
	return nil
}

// Sorts one via subject into its rule (AclRule.via, QD-764), refusing one with two kinds set, autogroup:internet, which
// is a destination and no via (§8.4), or a kind that names no subject. One with no kind this code knows, from a later
// format, still names a via, so the rule takes no advertiser, and matches nothing.
func (self *AclState) classifyVia(rule *aclRule, via *protocol.AclTarget, field string) error {
	rule.viaNamed = true
	kindCount := 0
	count := func(set bool) {
		if set {
			kindCount += 1
		}
	}
	count(len(via.GetAtom()) != 0)
	count(len(via.GetSidecarId()) != 0)
	count(len(via.GetNetworkId()) != 0)
	count(len(via.GetClientId()) != 0)
	subjectKindCount := kindCount
	count(len(via.GetRepoId()) != 0)
	count(len(via.GetSocketTokens()) != 0 || via.GetSocketPrefix())
	count(via.GetPublicName() != "")
	count(via.GetMailSend())
	count(via.GetRepoKind() != protocol.RepoKind_REPO_KIND_UNSPECIFIED)
	switch {
	case 1 < kindCount:
		return aclRowsRefusal("%s sets %d kinds", field, kindCount)
	case kindCount == 1 && subjectKindCount == 0:
		return aclRowsRefusal("%s names no subject", field)
	}
	switch {
	case len(via.GetAtom()) != 0:
		atom, err := aclRowsId(via.GetAtom(), field+".atom")
		if err != nil {
			return err
		}
		switch autogroup, _ := aclAtomAutogroup(atom); autogroup {
		case protocol.AclAutogroup_ACL_AUTOGROUP_SELF:
			rule.viaSelf = true
		case protocol.AclAutogroup_ACL_AUTOGROUP_INTERNET:
			return aclRowsRefusal("%s names autogroup:internet, which is no via", field)
		default:
			rule.viaAtoms = append(rule.viaAtoms, self.atomIndex(atom))
		}
	case len(via.GetSidecarId()) != 0:
		sidecarId, err := aclRowsId(via.GetSidecarId(), field+".sidecar_id")
		if err != nil {
			return err
		}
		rule.viaSidecars = append(rule.viaSidecars, sidecarId)
	case len(via.GetClientId()) != 0:
		clientId, err := aclRowsId(via.GetClientId(), field+".client_id")
		if err != nil {
			return err
		}
		rule.viaClients = append(rule.viaClients, clientId)
	case len(via.GetNetworkId()) != 0:
		networkId, err := aclRowsId(via.GetNetworkId(), field+".network_id")
		if err != nil {
			return err
		}
		rule.viaNetworks = append(rule.viaNetworks, networkId)
	}
	return nil
}

// QD-004's second half (QD-764): each route row of the rows' BridgeRows adds its advertiser to the via subjects of the
// route rules it names that name no via of their own, a policy rule by its 16-byte id and an activated grant by its
// grant id. Bytes no verifier folded add no advertiser, the closed direction, as egressMode reads every mode there as
// none: such a rule then reaches no via.
func (self *AclState) indexRouteAdvertisers() {
	rows, err := ParseBridgeRows(self.rows.GetBridge())
	if err != nil {
		self.bridgeMalformed = true
		return
	}
	if len(rows.GetRoutes()) == 0 {
		return
	}
	ruleIndexes := make(map[string][]int32, len(self.rules))
	for i := range self.rules {
		ruleId := string(self.rules[i].row.GetRuleId())
		ruleIndexes[ruleId] = append(ruleIndexes[ruleId], int32(i))
	}
	for _, route := range rows.GetRoutes() {
		advertiser := Id(route.GetAdvertiser())
		for _, routeRuleId := range route.GetRouteRuleIds() {
			for _, index := range ruleIndexes[string(routeRuleId)] {
				rule := &self.rules[index]
				if rule.viaNamed || !rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) || slices.Contains(rule.viaSidecars, advertiser) {
					continue
				}
				rule.viaSidecars = append(rule.viaSidecars, advertiser)
			}
		}
	}
}

// Indexes the active Suspends.
func (self *AclState) indexSuspensions() error {
	for i, suspension := range self.rows.GetSuspensions() {
		subject, err := aclRowsId(suspension.GetSubject(), fmt.Sprintf("suspensions[%d].subject", i))
		if err != nil {
			return err
		}
		self.suspended[subject] = true
	}
	return nil
}

// Indexes the rows' repos and their folded access logs.
func (self *AclState) indexRepos() error {
	adminInbox := false
	teamInbox := false
	listenersRepo := false
	for i, row := range self.rows.GetRepos() {
		field := fmt.Sprintf("repos[%d]", i)
		repoId, err := aclRowsId(row.GetRepoId(), field+".repo_id")
		if err != nil {
			return err
		}
		if repoId == (Id{}) {
			return aclRowsRefusal("%s names the wildcard repo", field)
		}
		if _, found := self.repos[repoId]; found {
			return aclRowsRefusal("%s repeats a repo", field)
		}
		if !aclRepoInboxFits(row.GetKind(), row.GetInbox()) {
			return aclRowsRefusal("%s has an invalid inbox role", field)
		}
		if !aclRepoLabelMacFits(row.GetKind(), row.GetLabelMac()) {
			return aclRowsRefusal("%s has a label_mac that does not fit its kind", field)
		}
		if row.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN {
			if adminInbox {
				return aclRowsRefusal("%s repeats the network admin inbox", field)
			}
			adminInbox = true
		}
		if AclRepoIsTeamInbox(row) && aclRepoRowStands(row) {
			// one standing Team inbox a network (DESIGN-COMPUTE §20.4), which the check and the fold keep
			if teamInbox {
				return aclRowsRefusal("%s repeats the standing Team inbox", field)
			}
			teamInbox = true
		}
		if row.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
			if listenersRepo || !aclListenersRepoRowFits(row) {
				return aclRowsRefusal("%s is an invalid or repeated listeners repo", field)
			}
			listenersRepo = true
		}
		repo := &aclRepoState{
			row:      row,
			kind:     row.GetKind(),
			admins:   map[Id]bool{},
			revoked:  map[Id]bool{},
			consents: map[Id]bool{},
		}
		if len(row.GetOwnerMemberId()) != 0 {
			if repo.ownerId, err = aclRowsId(row.GetOwnerMemberId(), field+".owner_member_id"); err != nil {
				return err
			}
		}
		deletion := row.GetDeletion()
		repo.deleted = deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0
		for j, consentedBytes := range row.GetConsentedSidecarIds() {
			sidecarId, err := aclRowsId(consentedBytes, fmt.Sprintf("%s.consented_sidecar_ids[%d]", field, j))
			if err != nil {
				return err
			}
			repo.consents[sidecarId] = true
		}
		for j, admin := range row.GetAdmins() {
			sidecarId, err := aclRowsId(admin.GetSidecarId(), fmt.Sprintf("%s.admins[%d].sidecar_id", field, j))
			if err != nil {
				return err
			}
			// a removed admin's row stays for RepoAdminAt's earlier positions (QD-743) and administers nothing now
			if AclRepoAdminStands(admin) {
				repo.admins[sidecarId] = true
			}
		}
		for j, revoke := range row.GetRevokes() {
			subject, err := aclRowsId(revoke.GetSubject(), fmt.Sprintf("%s.revokes[%d].subject", field, j))
			if err != nil {
				return err
			}
			repo.revoked[subject] = true
		}
		for j, grant := range row.GetGrants() {
			subject, err := aclRowsId(grant.GetSubject(), fmt.Sprintf("%s.grants[%d].subject", field, j))
			if err != nil {
				return err
			}
			repo.grants = append(repo.grants, aclRepoGrant{row: grant, subject: subject, expiresMs: grant.GetExpires()})
		}
		for j, share := range row.GetShares() {
			subject, err := aclRowsId(share.GetSubject(), fmt.Sprintf("%s.shares[%d].subject", field, j))
			if err != nil {
				return err
			}
			repo.shares = append(repo.shares, aclRepoShare{row: share, subject: subject, expiresMs: share.GetExpires()})
		}
		self.repos[repoId] = repo
		if repo.kind == protocol.RepoKind_REPO_KIND_VAULT && !repo.deleted && repo.ownerId != (Id{}) {
			// As for the directory, retained creator rows give the log position. The lower id breaks a tie.
			current := self.memberVaultIds[repo.ownerId]
			created := directoryRepoCreatedAt(row)
			currentAt := directoryRepoCreatedAt(self.Repo(current))
			if current == (Id{}) || created < currentAt || created == currentAt && repoId.Cmp(current) < 0 {
				self.memberVaultIds[repo.ownerId] = repoId
			}
		}
	}
	return nil
}

// Indexes the Genesis's config repo: the row the rows hold for it, which must be of kind config, or else the state's
// own row, with holders_shrunk_at 0 (the file's header, QD-719, QD-762). A view with no Genesis, or one naming no
// config repo, indexes none.
func (self *AclState) indexConfigRepo() error {
	genesis := self.view.Genesis()
	if genesis == nil {
		return nil
	}
	configRepoId, err := IdFromBytes(genesis.GetConfigRepoId())
	if err != nil || configRepoId == (Id{}) {
		return nil
	}
	self.configRepoId = configRepoId
	if repo, found := self.repos[configRepoId]; found {
		if repo.kind != protocol.RepoKind_REPO_KIND_CONFIG {
			return aclRowsRefusal("repos give the config repo another kind")
		}
		return nil
	}
	self.repos[configRepoId] = &aclRepoState{
		row: &protocol.AclRepo{
			RepoId: configRepoId.Bytes(),
			Kind:   protocol.RepoKind_REPO_KIND_CONFIG,
		},
		kind:     protocol.RepoKind_REPO_KIND_CONFIG,
		admins:   map[Id]bool{},
		revoked:  map[Id]bool{},
		consents: map[Id]bool{},
	}
	return nil
}

// Indexes every sidecar the view holds: classes it, gathers its atoms and builds its rule sets.
func (self *AclState) indexSidecars(sidecarListedAtoms map[Id][]int32) {
	sidecarIds := slices.Clone(self.view.SidecarIds())
	slices.SortFunc(sidecarIds, Id.Cmp)
	sidecarIds = slices.Compact(sidecarIds)
	self.sidecars = make([]aclSidecarState, 0, len(sidecarIds))
	admission := self.view.Sidecar
	if config, ok := self.view.(*ConfigState); ok {
		// ACL indexing uses the verified row's subject facts. The identity key is needed when checking signatures.
		admission = config.sidecarAdmission
	}
	for _, sidecarId := range sidecarIds {
		facts := admission(sidecarId)
		if facts == nil || facts.Row == nil {
			continue
		}
		self.sidecarIndexes[sidecarId] = int32(len(self.sidecars))
		self.sidecars = append(self.sidecars, self.newSidecarState(sidecarId, facts, sidecarListedAtoms[sidecarId]))
	}

	newBits := func() aclBits {
		return make(aclBits, self.ruleWordCount)
	}
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		sidecar.srcRules = newBits()
		sidecar.dialRules = newBits()
		sidecar.viaRules = newBits()
		sidecar.listenRules = newBits()
		if !sidecar.valid {
			continue
		}
		for _, atomIndex := range sidecar.atoms {
			sidecar.srcRules.union(self.srcRulesByAtom[atomIndex])
		}
		if self.mailEnclaveIncarnation(sidecar) {
			for j := range self.rules {
				if rule := &self.rules[j]; rule.mailEnclave {
					sidecar.srcRules.set(rule.index)
				}
			}
		}
		if sidecar.paired {
			// D-ACL-29: the member's atoms for reach rules alone
			for j := range self.rules {
				rule := &self.rules[j]
				if !sidecar.srcRules.has(rule.index) || rule.pairedReach() {
					continue
				}
				sidecar.srcRules.clear(rule.index)
				if self.impliedReach(rule) {
					if sidecar.impliedReachRules == nil {
						sidecar.impliedReachRules = newBits()
					}
					sidecar.impliedReachRules.set(rule.index)
				}
			}
		}
		if sidecar.ephemeral {
			sidecar.ceilingRules = newBits()
			for _, atomIndex := range sidecar.atoms {
				if self.namesSidecarDirectly(sidecar, atomIndex) {
					sidecar.ceilingRules.union(self.srcRulesByAtom[atomIndex])
				}
			}
		}
		for j := range self.rules {
			rule := &self.rules[j]
			if rule.allows(protocol.AclAction_ACL_ACTION_DIAL) && self.sidecarIsSubjectTarget(sidecar, rule) {
				sidecar.dialRules.set(rule.index)
			}
			if rule.allows(protocol.AclAction_ACL_ACTION_ROUTE) && self.sidecarIsVia(sidecar, rule) {
				sidecar.viaRules.set(rule.index)
			}
			if rule.allows(protocol.AclAction_ACL_ACTION_LISTEN) && 0 < len(rule.sockets) && sidecar.srcRules.has(rule.index) {
				sidecar.listenRules.set(rule.index)
			}
		}
	}
}

// Classes one admission and gathers what a check reads of it.
func (self *AclState) newSidecarState(sidecarId Id, facts *AclSidecar, listedAtoms []int32) aclSidecarState {
	row := facts.Row
	itself, person := configRowSuspended(sidecarId, row, self.suspendNames)
	sidecar := aclSidecarState{
		id:           sidecarId,
		facts:        facts,
		revoked:      row.GetRevokedAt() != 0,
		parked:       self.view.Parked(sidecarId),
		suspended:    itself || person,
		notAfterMs:   row.GetNotAfter(),
		tagged:       0 < len(facts.TagIds),
		ephemeral:    facts.Ephemeral,
		readOnly:     facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY),
		memberId:     facts.MemberId,
		configWriter: self.view.IsConfigWriter(sidecarId),

		personSuspended: person && !itself,
	}
	// a Go app's sidecar takes the one atom of its file and no autogroup (acl_go_app.go)
	if self.indexGoApp(&sidecar) {
		return sidecar
	}
	// Only an ordinary admission takes a subject class and rule atoms. indexAgentsVaults judges the dual rows.
	sidecar.valid = sidecar.tagged != (facts.MemberId != Id{})
	if !sidecar.valid {
		sidecar.class = AclSubjectClassOther
		return sidecar
	}
	sidecar.paired = !sidecar.tagged && !sidecar.ephemeral && facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
	if sidecar.paired {
		sidecar.former = configFormerMemberDevice(row)
		// no config writer whatever its member's role, and once a store indexer stands no admission (retire)
		sidecar.configWriter = false
		sidecar.valid = !self.storeIndexerStands
	}
	switch {
	case sidecar.paired:
		sidecar.class = AclSubjectClassPaired
	case sidecar.ephemeral:
		sidecar.class = AclSubjectClassEphemeral
	case sidecar.tagged:
		sidecar.class = AclSubjectClassTagged
	default:
		sidecar.class = AclSubjectClassMemberDevice
	}
	atoms := slices.Clone(listedAtoms)
	sidecar.autogroups = aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR) |
		aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
	if sidecar.tagged {
		// a tagged subject takes its tags and no user atom (§8.4)
		sidecar.autogroups |= aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED)
		// a tag no row or rule names grants nothing, so it takes no index
		for _, tagId := range facts.TagIds {
			if index, found := self.atomIndexes[tagId]; found {
				atoms = append(atoms, index)
			}
		}
		sidecar.owner, sidecar.hasOwner = self.view.Sponsor(sidecarId)
	} else {
		member := self.view.Member(facts.MemberId)
		sidecar.memberGone = member == nil
		sidecar.owner = facts.MemberId
		sidecar.hasOwner = true
		// untagged sidecars are autogroup:member, ephemeral ones too (plan-ACL-small-readings #8), and
		// only untagged ephemeral ones autogroup:ephemeral (§8.4)
		sidecar.autogroups |= aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
		if sidecar.ephemeral {
			sidecar.autogroups |= aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL)
		}
		sidecar.autogroups |= aclRoleAutogroups(member.GetRole())
		atoms = append(atoms, self.memberAtoms[facts.MemberId]...)
	}
	for autogroup := protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER; autogroup <= aclAutogroupMax; autogroup += 1 {
		if sidecar.autogroups&aclAutogroupBit(autogroup) != 0 {
			atoms = append(atoms, int32(autogroup))
		}
	}
	slices.Sort(atoms)
	sidecar.atoms = slices.Compact(atoms)
	return sidecar
}

// Whether a store indexer's designation stands at this state: a subject the view names that no active Suspend names.
func (self *AclState) indexStoreIndexer() {
	view, ok := self.view.(aclStoreIndexerView)
	if !ok {
		return
	}
	for _, subjectId := range view.aclStoreIndexerSubjects() {
		if !self.suspended[subjectId] {
			self.storeIndexerStands = true
			return
		}
	}
}

// Whether a store indexer's designation stands at this state (§7.9's retire row), as this state's acl part reads it.
func (self *AclState) StoreIndexerStands() bool {
	return self.storeIndexerStands
}

// Whether the sidecar's admission is a paired one, capability bit 5 (D-ACL-29), whether or not it still grants.
func (self *AclState) Paired(sidecarId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.paired
}

// Whether the sidecar is a pair of memberId's own that stands: admitted by the pair row, neither unpaired nor suspended,
// and no store indexer standing, which ends every pair's admission.
func (self *AclState) pairedFor(sidecarId Id, memberId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.paired && sidecar.valid && sidecar.memberId == memberId &&
		!sidecar.revoked && !sidecar.parked && !sidecar.suspended && !sidecar.memberGone
}

// Whether a rule's subject targets name the sidecar as a destination: an atom it holds, or its id.
// autogroup:self depends on the source, so a check reads it, never this.
func (self *AclState) sidecarIsSubjectTarget(sidecar *aclSidecarState, rule *aclRule) bool {
	for _, atomIndex := range rule.atomTargets {
		if _, found := slices.BinarySearch(sidecar.atoms, atomIndex); found {
			return true
		}
	}
	return slices.Contains(rule.sidecarTargets, sidecar.id)
}

// Whether a rule's via subjects name the sidecar: an atom it holds or its id among the rule's via, or, for a rule that
// names no via, among the advertisers whose route rows name the rule (QD-764). autogroup:self depends on the source, so
// a check reads it, never this.
func (self *AclState) sidecarIsVia(sidecar *aclSidecarState, rule *aclRule) bool {
	for _, atomIndex := range rule.viaAtoms {
		if _, found := slices.BinarySearch(sidecar.atoms, atomIndex); found {
			return true
		}
	}
	return slices.Contains(rule.viaSidecars, sidecar.id)
}

// The state's (n, A_n).
func (self *AclState) Pin() *bridge.AuthPin {
	return self.pin
}

// The rows this state was built from, which a caller must not change.
func (self *AclState) Rows() *protocol.AclRows {
	return self.rows
}

// Whether the rows hold a network's document rather than the implicit one (owner decisions 50, 105).
func (self *AclState) HasDocument() bool {
	return self.rows.GetHasDocument()
}

// A repo's folded row, or nil when the state holds no such repo. The config repo's is the state's own where the
// rows hold none (QD-719). The caller must not change it.
func (self *AclState) Repo(repoId Id) *protocol.AclRepo {
	if repo, found := self.repos[repoId]; found {
		return repo.row
	}
	return nil
}

// Every repo the state holds, sorted: the rows' repos and the config repo, which the rows may not hold (QD-719). What
// lists a network's repos reads this, not Rows.
func (self *AclState) RepoIds() []Id {
	repoIds := make([]Id, 0, len(self.repos))
	for repoId := range self.repos {
		repoIds = append(repoIds, repoId)
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds
}

// The network's config repo, the Genesis's, and false for a view with no Genesis.
func (self *AclState) ConfigRepoId() (Id, bool) {
	return self.configRepoId, self.configRepoId != (Id{})
}

// Whether an active Suspend stops the subject: one that names it, or for a person's untagged device one that names the
// person (configRowSuspended). What every access asks. A check of the log asks suspendNames, and logDeny for a person's.
func (self *AclState) Suspended(subjectId Id) bool {
	if self.suspendNames(subjectId) {
		return true
	}
	sidecar := self.sidecarState(subjectId)
	return sidecar != nil && sidecar.suspended
}

// Whether an active Suspend names the subject itself (plan-ACL-folded-grant-state #1), for §7.9's leaves rule and the
// log's other checks.
func (self *AclState) suspendNames(subjectId Id) bool {
	return self.suspended[subjectId]
}

// Whether the sidecar is suspended or parked: out of use until somebody restores it.
func (self *AclState) held(sidecarId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return self.Suspended(sidecarId) || sidecar != nil && sidecar.parked
}

// The indexed sidecar, or nil.
func (self *AclState) sidecarState(sidecarId Id) *aclSidecarState {
	if index, found := self.sidecarIndexes[sidecarId]; found {
		return &self.sidecars[index]
	}
	return nil
}

// The number of rules set in a bitset, for tests.
func (self aclBits) count() int {
	total := 0
	for _, word := range self {
		total += bits.OnesCount64(word)
	}
	return total
}
