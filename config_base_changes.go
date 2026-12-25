// What a base may change, by who signed it (§7.5's roles table, §7.9's base row), once the team_roles feature is on. More
// people's devices write config heads than may change what is in them: an IT admin's device folds the log, and a Network
// admin's saves the access policy but not the network's settings. So a base changes only what its signer's member may:
//
//	the access policy        its document, tables and records (configPolicyPaths): one with policy (MemberRightPolicy)
//	service_settings         an Owner or an Admin
//	versioning_rules         one with policy
//	bridge/block             an Owner or an Admin
//
// A record put back counts as a change, though one who may sign it once signed it. What the log itself decides, members,
// devices, grants, repos, folds with every base, whoever signs it.
//
//	full readers    CheckConfigBase compares the head's files with those of the head the base before names, by the
//	                SHA-256 a state keeps of them (configCheckHeadChanges)
//	api, the gates  open no head, so they compare the rows (ConfigLog.checkBaseLogPart). Everything in AclRows that
//	                comes from the policy is what the base before gives, moved on by what the log did since
//	                (configCheckPolicyRows). Two things they can't tell from the rows, and refuse: the mail indexers'
//	                first rules, and an audit reader whom an opt-in since the base before let in. That base is one for
//	                somebody with policy. One they can't tell and take: a person whom this very fold lets in may be in
//	                a group, since a policy may name people before they join. Full readers refuse it if the policy
//	                doesn't.
//	the writer      signs no such base. A head somebody else's device pushed with such a change, whose base got lost,
//	                waits for the device of one who may make it (ConfigWriter.leave)
//
// The repos, suspensions and spent grants of a base are the log's in every network, with the feature or without, since
// a compile takes them over as they are (configCheckCarriedRows).
//
// A reader that starts at a base has no base before it to compare with, and takes it as it takes any first base.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The base changes something its signer's member may not change.
	ErrConfigBaseChange = errors.New("the base changes what its signer may not")
	// The network's newest config head, or what its next base folds, holds a change this device's member may not make,
	// and no base has published it. Nothing was signed or saved.
	ErrConfigBaseLeft = errors.New("a change to the network's rules or settings waits for the device of somebody who may make it; try again once it's published")
)

// The head files that make the access policy. A state and authlog/ keep one digest over them all (policySha256), so
// another list needs another name in authlog/: a digest over the older list would read as a change.
var configPolicyPaths = []string{
	ConfigHeadPolicyPath, ConfigHeadTagsPath, ConfigHeadGroupsPath, ConfigHeadRulesPath, ConfigHeadLabelsPath,
	ConfigHeadResolvePath, ConfigHeadComputePath, ConfigHeadTlsPath, ConfigHeadSocketKeyPath,
}

// The SHA-256 over the head's configPolicyPaths, each by its own digest or as absent. The files' text counts, not how
// it's sealed. Nothing is read, since a head keeps each file's digest.
func (self *ConfigHead) policySha256() []byte {
	hash := sha256.New()
	for _, path := range configPolicyPaths {
		digest := self.recordSha256(path)
		hash.Write([]byte{byte(len(digest))})
		hash.Write(digest)
	}
	return hash.Sum(nil)
}

// Whether a base that signerId signs on state may change what allow's members may: any base before team_roles is on.
func configBaseMayChange(state *ConfigState, signerId Id, allow configRecordSigns) bool {
	if !state.AuthFeatureOn(AuthFeatureTeamRoles) {
		return true
	}
	row, standing := state.standingSidecar(signerId, state.TimeMs())
	memberId, untagged := configRowMember(row)
	return standing && untagged && allow(state, memberId)
}

// Refuses a head whose base, signed by signerId on state, would change what signerId's member may not:
// ErrConfigBaseChange. ErrConfigHeadUnavailable where state doesn't know the files of its own base's head.
func configCheckHeadChanges(state *ConfigState, signerId Id, head *ConfigHead) error {
	for _, part := range []struct {
		name  string
		held  []byte
		holds []byte
		allow configRecordSigns
	}{
		{name: "the access policy", held: state.headPolicySha256, holds: head.policySha256(), allow: configPolicySigns},
		{name: ConfigHeadServiceSettingsPath, held: state.headSettingsRecordSha256, holds: head.recordSha256(ConfigHeadServiceSettingsPath), allow: configAdminSigns},
		{name: ConfigHeadVersioningRulesPath, held: state.headVersioningRulesRecordSha256, holds: head.recordSha256(ConfigHeadVersioningRulesPath), allow: configPolicySigns},
		{name: ConfigHeadBridgeBlockPath, held: state.headBridgeBlockSha256, holds: head.recordSha256(ConfigHeadBridgeBlockPath), allow: configAdminSigns},
	} {
		if bytes.Equal(part.held, part.holds) || configBaseMayChange(state, signerId, part.allow) {
			continue
		}
		if len(state.headPolicySha256) == 0 {
			return fmt.Errorf("%w: the files of the newest base's config head are not known here", ErrConfigHeadUnavailable)
		}
		return fmt.Errorf("%w: %s, by %s", ErrConfigBaseChange, part.name, signerId)
	}
	return nil
}

// Refuses, at a reader that opens no head, a base whose rows hold another log part than this log at the base's fold
// (configCheckLogPart), or that changes what its signer's member may not (this file's header). acl is the rows' acl
// where the caller has it open, nil to read it from them.
func (self *ConfigLog) checkBaseLogPart(state *ConfigState, signerId Id, header *bridge.ProjectionHeader, rowsBytes []byte, acl *protocol.AclRows) error {
	held, headTimeMs, err := self.foldLogRows(state, header)
	if err != nil {
		return fmt.Errorf("the rows at folded_through %d: %w", header.GetFoldedThrough(), err)
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		return fmt.Errorf("rows: %w", err)
	}
	part, err := configLogPart(held)
	if err != nil {
		return err
	}
	if err := configCompareLogPart(rows, part); err != nil {
		return err
	}
	if acl == nil {
		if acl, err = configRowsAcl(rows); err != nil {
			return err
		}
	}
	if err := configCheckCarriedRows(held.AclStatements, headTimeMs, acl); err != nil {
		return err
	}
	if !configBaseMayChange(state, signerId, configAdminSigns) {
		if !proto.Equal(configRowsSettingsOrDefault(rows.GetSettings()), state.Settings()) || !configRowsEqual(rows.GetTeamScopes(), state.teamScopes) {
			return fmt.Errorf("%w: rows: settings", ErrConfigBaseChange)
		}
	}
	if configBaseMayChange(state, signerId, configPolicySigns) {
		return nil
	}
	before, beforeAcl, err := self.newestBaseRows(state)
	if err != nil {
		return err
	}
	return configCheckPolicyRows(before, beforeAcl, held, headTimeMs, acl)
}

// The rows of state's newest base with their acl opened, the caller's to read and not to change.
func (self *ConfigLog) newestBaseRows(state *ConfigState) (*bridge.ProjectionRows, *protocol.AclRows, error) {
	rows, _, err := self.foldSource(state, state.base.header.GetFoldedThrough())
	if err != nil {
		return nil, nil, err
	}
	if self.indexedReplay {
		return rows, self.indexedAcl, nil
	}
	acl, err := configRowsAcl(rows)
	return rows, acl, err
}

// A base's rows' acl, opened.
func configRowsAcl(rows *bridge.ProjectionRows) (*protocol.AclRows, error) {
	acl := &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), acl); err != nil {
		return nil, fmt.Errorf("rows: acl: %w", err)
	}
	return acl, nil
}

// Refuses a base's acl whose repos, suspensions or spent grants are not what a compile at headTimeMs takes over from
// held, the log's at the base's fold.
func configCheckCarriedRows(held *protocol.AclRows, headTimeMs int64, acl *protocol.AclRows) error {
	carried := aclCarriedRows(held, headTimeMs)
	want := &protocol.AclRows{
		Repos:       slices.Clone(carried.GetRepos()),
		Suspensions: slices.Clone(carried.GetSuspensions()),
		SpentGrants: slices.Clone(carried.GetSpentGrants()),
	}
	aclSortRows(want)
	switch {
	case !configRowsEqual(acl.GetRepos(), want.GetRepos()):
		return errors.New("rows: repos are not the log's at the fold")
	case !configRowsEqual(acl.GetSuspensions(), want.GetSuspensions()):
		return errors.New("rows: suspensions are not the log's at the fold")
	case !configRowsEqual(acl.GetSpentGrants(), want.GetSpentGrants()):
		return errors.New("rows: spent_grants are not the log's at the fold")
	}
	return nil
}

// Refuses a base's acl that the policy of the base before doesn't give. before and beforeAcl are that base's rows, held
// the log's at the new base's fold, and headTimeMs the time of the newest record that fold holds, 0 where it didn't
// move.
func configCheckPolicyRows(before *bridge.ProjectionRows, beforeAcl *protocol.AclRows, held *ConfigCompileRows, headTimeMs int64, acl *protocol.AclRows) error {
	audit, known := configAuditAt(beforeAcl.GetAudit(), held.AclStatements.GetAudit(), headTimeMs)
	for _, part := range []struct {
		name string
		same bool
	}{
		{name: "has_document", same: acl.GetHasDocument() == beforeAcl.GetHasDocument()},
		{name: "evidence_default", same: slices.Equal(acl.GetEvidenceDefault(), beforeAcl.GetEvidenceDefault())},
		{name: "requests", same: configRowsEqual(acl.GetRequests(), beforeAcl.GetRequests())},
		{name: "rules", same: configRowsEqual(acl.GetRules(), configPolicyRulesAt(beforeAcl, held.AclStatements, headTimeMs))},
		{name: "compute_rows", same: proto.Equal(acl.GetComputeRows(), beforeAcl.GetComputeRows())},
		{name: "implicit_admission_tag_ids", same: slices.EqualFunc(acl.GetImplicitAdmissionTagIds(), beforeAcl.GetImplicitAdmissionTagIds(), bytes.Equal)},
		{name: "audit", same: known && proto.Equal(acl.GetAudit(), audit)},
	} {
		if !part.same {
			return fmt.Errorf("%w: rows: %s", ErrConfigBaseChange, part.name)
		}
	}
	return configCheckPolicyAtoms(before, held, acl)
}

// The rules a base has while the policy stays as beforeAcl's: the policy's own, the grants held activated that still
// stand, and the mail indexers' over the repos held.
func configPolicyRulesAt(beforeAcl *protocol.AclRows, held *protocol.AclRows, headTimeMs int64) []*protocol.AclRule {
	requestIds := map[Id]bool{}
	for _, request := range beforeAcl.GetRequests() {
		if ruleId, err := IdFromBytes(request.GetRuleId()); err == nil {
			requestIds[ruleId] = true
		}
	}
	want := &protocol.AclRows{}
	var mailAtom []byte
	for _, rule := range beforeAcl.GetRules() {
		switch {
		case len(rule.GetSourceRuleId()) != 0:
		case bytes.Equal(rule.GetRuleId(), aclKindRuleId(0).Bytes()) || bytes.Equal(rule.GetRuleId(), aclKindRuleId(1).Bytes()):
			for _, atom := range rule.GetSrcAtoms() {
				mailAtom = atom
			}
		default:
			want.Rules = append(want.Rules, rule)
		}
	}
	for _, rule := range held.GetRules() {
		if len(rule.GetSourceRuleId()) == 0 {
			continue
		}
		if kept := aclGrantKeptAt(rule, requestIds, headTimeMs); kept != nil {
			want.Rules = append(want.Rules, kept)
		}
	}
	if mailAtom != nil {
		want.Rules = append(want.Rules, aclKindRules(mailAtom, held.GetRepos())...)
	}
	aclSortRows(want)
	return want.GetRules()
}

// The audit reader a base has while the policy stays as before's: none once the opt-in ended or was withdrawn. False
// where the opt-in is another than before's, whose reader only the policy says.
func configAuditAt(before *protocol.AclAudit, held *protocol.AclAudit, headTimeMs int64) (*protocol.AclAudit, bool) {
	record := held.GetAuditOptIn()
	if len(record) == 0 {
		return nil, true
	}
	if notAfter, ok := aclAuditNotAfter(record); ok && notAfter <= headTimeMs {
		return nil, true
	}
	return before, bytes.Equal(record, before.GetAuditOptIn())
}

// Refuses a base's atoms that the policy of the base before doesn't give:
//
//	a tag's sidecars       the standing ones that carry it at the fold
//	a tag's owners         as before, less who left; one who joined or changed role since may have come or gone, since
//	                       an owner may be named by role
//	a group's members      as before, less who left; one who joined since may have come
//	anything else          as before
//
// No atom is new. One may be missing where it had neither owner nor member and nothing in the rows names it, as a
// grant's subject is once the grant ended.
func configCheckPolicyAtoms(before *bridge.ProjectionRows, held *ConfigCompileRows, acl *protocol.AclRows) error {
	roles := func(members []*bridge.MemberRow) map[string]bridge.MemberRole {
		byMember := map[string]bridge.MemberRole{}
		for _, member := range members {
			byMember[string(member.GetMemberId())] = member.GetRole()
		}
		return byMember
	}
	rolesBefore, rolesNow := roles(before.GetMembers()), roles(held.Members)
	stayed := func(memberId string) bool {
		_, was := rolesBefore[memberId]
		return was
	}
	keptRole := func(memberId string) bool {
		return stayed(memberId) && rolesBefore[memberId] == rolesNow[memberId]
	}

	// each tag's sidecars, those that carry it at either fold, and whether each stands with it now
	carriers := map[string]map[string]bool{}
	carry := func(sidecars []*bridge.SidecarRow, stands func(row *bridge.SidecarRow) bool) {
		for _, row := range sidecars {
			for _, tagId := range row.GetTagIds() {
				if carriers[string(tagId)] == nil {
					carriers[string(tagId)] = map[string]bool{}
				}
				carriers[string(tagId)][string(row.GetSidecarId())] = stands(row)
			}
		}
	}
	carry(before.GetSidecars(), func(row *bridge.SidecarRow) bool { return false })
	carry(held.Sidecars, func(row *bridge.SidecarRow) bool { return row.GetRevokedAt() == 0 })

	atoms := map[string]*protocol.AclAtom{}
	for _, atom := range acl.GetAtoms() {
		if atoms[string(atom.GetAtom())] != nil {
			return fmt.Errorf("%w: rows: an atom twice", ErrConfigBaseChange)
		}
		atoms[string(atom.GetAtom())] = atom
	}
	named := aclRowsNamedAtoms(acl)
	matched := 0
	for _, was := range held.AclStatements.GetAtoms() {
		atomId := string(was.GetAtom())
		atom := atoms[atomId]
		if atom == nil {
			if 0 < len(was.GetMemberIds())+len(was.GetTagOwnerMemberIds()) || named[atomId] {
				return fmt.Errorf("%w: rows: an atom is missing", ErrConfigBaseChange)
			}
			continue
		}
		matched += 1
		sidecarsKept := true
		for sidecarId, in := range configListed(was.GetSidecarIds(), atom.GetSidecarIds()) {
			stands, carried := carriers[atomId][sidecarId]
			sidecarsKept = sidecarsKept && (carried && in.now == stands || !carried && in.now == in.was)
		}
		for sidecarId, stands := range carriers[atomId] {
			sidecarsKept = sidecarsKept && (!stands || slices.ContainsFunc(atom.GetSidecarIds(), func(listed []byte) bool { return string(listed) == sidecarId }))
		}
		switch {
		case !sidecarsKept:
			return fmt.Errorf("%w: rows: a tag's devices", ErrConfigBaseChange)
		case !configMembersKept(was.GetTagOwnerMemberIds(), atom.GetTagOwnerMemberIds(), rolesNow, keptRole):
			return fmt.Errorf("%w: rows: a tag's owners", ErrConfigBaseChange)
		case !configMembersKept(was.GetMemberIds(), atom.GetMemberIds(), rolesNow, stayed):
			return fmt.Errorf("%w: rows: a group's members", ErrConfigBaseChange)
		case !slices.EqualFunc(aclSortBytesList(was.GetClientIds()), atom.GetClientIds(), bytes.Equal) ||
			!slices.EqualFunc(aclSortBytesList(was.GetNetworkIds()), atom.GetNetworkIds(), bytes.Equal) ||
			was.GetRole() != atom.GetRole() || was.GetPrincipal() != atom.GetPrincipal():
			return fmt.Errorf("%w: rows: an atom", ErrConfigBaseChange)
		}
	}
	if matched != len(atoms) {
		return fmt.Errorf("%w: rows: an atom is new", ErrConfigBaseChange)
	}
	return nil
}

// Which of two lists an id is in.
type configListedIn struct {
	was bool
	now bool
}

// Every id of either list, by the lists it's in.
func configListed(was [][]byte, now [][]byte) map[string]configListedIn {
	listed := map[string]configListedIn{}
	for _, id := range was {
		listed[string(id)] = configListedIn{was: true}
	}
	for _, id := range now {
		listed[string(id)] = configListedIn{was: listed[string(id)].was, now: true}
	}
	return listed
}

// Whether a list of members lost those who left, roles holding those who are here, and kept fixed's as they were.
func configMembersKept(was [][]byte, now [][]byte, roles map[string]bridge.MemberRole, fixed func(memberId string) bool) bool {
	for memberId, in := range configListed(was, now) {
		if _, here := roles[memberId]; !here {
			if in.now {
				return false
			}
			continue
		}
		if fixed(memberId) && in.was != in.now {
			return false
		}
	}
	return true
}

// The atoms that a base's rules, requests, budgets and audit reader name.
func aclRowsNamedAtoms(acl *protocol.AclRows) map[string]bool {
	named := map[string]bool{}
	add := func(atoms [][]byte, targets ...[]*protocol.AclTarget) {
		for _, atom := range atoms {
			named[string(atom)] = true
		}
		for _, list := range targets {
			for _, target := range list {
				named[string(target.GetAtom())] = true
			}
		}
	}
	for _, rule := range acl.GetRules() {
		add(rule.GetSrcAtoms(), rule.GetTargets(), rule.GetVia())
	}
	for _, request := range acl.GetRequests() {
		add(request.GetSrcAtoms(), request.GetTargets())
		add(request.GetApproverAtoms())
	}
	for _, budget := range acl.GetComputeRows().GetBudgets() {
		add([][]byte{budget.GetSubject()})
	}
	add(acl.GetAudit().GetReaderAtoms())
	return named
}
