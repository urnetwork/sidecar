//go:build !ios_extension && !sidecar_http

// Who may change files in which folders of a repository, as an app's page and ur show it, and the person's acts on it
// (owner decisions 1593 and 1595; DESIGN-DETAILS 16): the rules in force, what they come to for each person, what waits,
// and what somebody did against them. All of it is this device's own copy, but where the branches stand, which evs lists.
//
//	rules     acl_prefix.go's set in force, by subject. A rule that a filer wrote in for an admin's own device is no rule of
//	          the person's, so it isn't in the list; the person's row says that a device of theirs differs
//	people    whoever can read the repo now. An admin's device sees everyone; any other sees its own person and those whom
//	          the rules name, which every reader can open anyway (KnowsPeople)
//	acts      a person's alone, never an agent's: the change is built on the set that they saw (At), and refused where another
//	          one landed since. A browser asks the person in the key origin's sheet, which reads the rules out of the very
//	          bytes that are signed (repo_folders_facts.go)
//	names     teamProjectNames'; a group and a tag by the names of the network's own policy
//
// No rule here keeps anybody from reading: a reader of a repo reads all of it.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the rules are on this device (RepoFolders.State).
const (
	RepoFoldersFree = "free"
	RepoFoldersHeld = "held"
	// the newest rules haven't opened here, or are a newer release's: this device changes nothing in the repo
	RepoFoldersWaiting = "waiting"
	RepoFoldersUpdate  = "update"
)

// Whom a rule names (RepoFolderWho.Kind).
const (
	RepoFolderWhoPerson    = "person"
	RepoFolderWhoRole      = "role"
	RepoFolderWhoDevice    = "device"
	RepoFolderWhoTag       = "tag"
	RepoFolderWhoEveryone  = "everyone"
	RepoFolderWhoPeople    = "people"
	RepoFolderWhoServers   = "servers"
	RepoFolderWhoTemporary = "temporary"
)

// Where somebody may change files, and why (RepoFolderPerson.Writes and Why).
const (
	RepoFolderWritesAll  = "all"
	RepoFolderWritesSome = "some"
	RepoFolderWritesNone = "none"

	RepoFolderWhyRule   = "rule"
	RepoFolderWhyRole   = "role"
	RepoFolderWhyOthers = "others"
	RepoFolderWhyReads  = "reads"
)

// What a role whose people changed waits for (RepoFolders.Roles).
const (
	RepoFolderRolesSoon      = "soon"
	RepoFolderRolesAsk       = "ask"
	RepoFolderRolesElsewhere = "elsewhere"
)

// How a branch stands to the newest rules (RepoFolderBranch.State).
const (
	RepoFolderBranchHeld    = "held"
	RepoFolderBranchNext    = "next"
	RepoFolderBranchStopped = "stopped"
)

// A change of the rules (RepoFoldersChangeArgs.Change).
const (
	// holds Subject to Folders
	RepoFoldersSave = "save"
	// takes Subject's rule away
	RepoFoldersRemove = "remove"
	// takes all rules away
	RepoFoldersLift      = "lift"
	RepoFoldersOthersOn  = "others_on"
	RepoFoldersOthersOff = "others_off"
	// each role's people as they are now
	RepoFoldersRoles = "roles"
)

var (
	// The network has no such repo any more, or it is of a kind that takes no folder rules.
	ErrRepoFoldersGone = errors.New("no repository that takes rules for folders")
	// This device may not change them.
	ErrRepoFoldersAdmin = errors.New("only an Owner's or Admin's device, or one that administers the repository, changes who may change files where")
	// Whom the change is about has no rule, or is gone.
	ErrRepoFoldersNobody = errors.New("nobody that a rule for folders can name")
	// The repo's rules changed as often as they can (AclPrefixSettings.SetMaxCount).
	ErrRepoFoldersFull = errors.New("the repository's rules for folders changed as often as they can")
	// More rules, folders or people in roles than one set holds (AclPrefixSettings).
	ErrRepoFoldersTooMany = errors.New("too many rules for folders for one repository")
	// The newest rules haven't opened here, or are a newer release's: nothing is built on them.
	ErrRepoFoldersWaiting = errors.New("the repository's newest rules for folders can't be read on this device")
	ErrRepoFoldersUpdate  = errors.New("the repository's rules for folders were made with a newer version of Sidecar")
	// This device writes nothing back: it isn't one of the network's own, or it is a temporary one.
	ErrRepoFoldersNotAllowed = errors.New("this device doesn't put files back")
)

// Whom a rule names.
type RepoFolderWho struct {
	Subject Id     `json:"subject"`
	Kind    string `json:"kind"`
	// "" where the network has none for them
	Name string `json:"name,omitempty"`
	// a built-in role: owner, admin or auditor
	Role string `json:"role,omitempty"`
	// a role's people, and a tag's devices
	People  int `json:"people,omitempty"`
	Devices int `json:"devices,omitempty"`
	// this device's own person
	Own bool `json:"own,omitempty"`
	// they can change the rules themselves
	ChangesRules bool `json:"changes_rules,omitempty"`
	Gone         bool `json:"gone,omitempty"`
}

// One subject's rule.
type RepoFolderRule struct {
	RepoFolderWho
	Everywhere bool `json:"everywhere,omitempty"`
	// by path, none inside another
	Folders []string `json:"folders,omitempty"`
}

// What the rules come to for one person.
type RepoFolderPerson struct {
	MemberId Id     `json:"member_id"`
	Name     string `json:"name,omitempty"`
	Own      bool   `json:"own,omitempty"`
	Writes   string `json:"writes"`
	// for some
	Folders []string `json:"folders,omitempty"`
	Why     string   `json:"why"`
	// a device of theirs may do something else
	DeviceDiffers bool `json:"device_differs,omitempty"`
}

// One branch against the newest rules; a repo without git has one with no name, its files.
type RepoFolderBranch struct {
	RefId Id     `json:"ref_id"`
	Name  string `json:"name,omitempty"`
	State string `json:"state"`
	// stopped: whose push, and the first path of it that the rules refuse
	PersonName string `json:"person_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Path       string `json:"path,omitempty"`
	CanReset   bool   `json:"can_reset,omitempty"`
}

// One change against the rules.
type RepoFolderBreach struct {
	PushId Id     `json:"push_id"`
	Path   string `json:"path"`
	// an EvsPrefixIgnoredKind
	Kind       string `json:"kind"`
	PersonName string `json:"person_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	AtMillis   int64  `json:"at_millis"`
}

// One set of rules that somebody filed.
type RepoFolderChange struct {
	At uint64 `json:"at"`
	// 0 where this device keeps the entry no longer
	AtMillis   int64  `json:"at_millis,omitempty"`
	PersonName string `json:"person_name,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Now        bool   `json:"now,omitempty"`
	Unreadable bool   `json:"unreadable,omitempty"`
}

// What a page shows of a repository's folder rules: the rules in force, what each person may change, what waits and what was done
// against them.
type RepoFolders struct {
	RepoId Id     `json:"repo_id"`
	State  string `json:"state"`
	// the position of the newest rules, 0 for none: what a change is built on
	At uint64 `json:"at"`
	// this device may change them
	Admin       bool              `json:"admin,omitempty"`
	OthersWrite bool              `json:"others_write"`
	Rules       []*RepoFolderRule `json:"rules"`
	// by name; everyone who reads the repo where KnowsPeople
	People      []*RepoFolderPerson `json:"people"`
	KnowsPeople bool                `json:"knows_people,omitempty"`
	// for an admin alone
	Choices []*RepoFolderWho `json:"choices,omitempty"`
	// nil BranchesError for a listing that came
	Branches        []*RepoFolderBranch `json:"branches"`
	BranchesUnknown bool                `json:"branches_unknown,omitempty"`
	// newest first
	Breaches    []*RepoFolderBreach `json:"breaches"`
	BreachCount int                 `json:"breach_count,omitempty"`
	CanPutBack  bool                `json:"can_put_back,omitempty"`
	Changes     []*RepoFolderChange `json:"changes"`
	Roles       string              `json:"roles,omitempty"`
	// this person can make a repo, for files that not everybody may read
	CanMakeRepo bool `json:"can_make_repo,omitempty"`
	Full        bool `json:"full,omitempty"`
}

// Which repository's folder rules to read, and whether its branches too.
type RepoFoldersArgs struct {
	RepoId Id `json:"repo_id"`
	// asks evs where the branches stand; else those alone that this device knows to be stopped
	Branches bool `json:"branches,omitempty"`
}

// The most breaches that one read answers.
const repoFoldersBreachCount = 50

// The state, its repo and this device, for a general repo that stands.
func (self *Sidecar) repoFoldersOf(repoId Id) (*ConfigState, *protocol.AclRepo, *EvsClient, Id, error) {
	identity, client := self.Identity(), self.EvsClient()
	if identity == nil || client == nil {
		return nil, nil, nil, Id{}, ErrSidecarNoIdentity
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, nil, nil, Id{}, err
	}
	repo := state.Repo(repoId)
	if repo == nil || !aclRepoRowStands(repo) || repo.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, nil, nil, Id{}, ErrRepoFoldersGone
	}
	return state, repo, client, identity.SidecarId, nil
}

// The folders' page of one repo. A person's or an app's read: an agent learns what it may write from the write.
func (self *Sidecar) RepoFolders(ctx context.Context, args *RepoFoldersArgs) (*RepoFolders, error) {
	state, repo, client, sidecarId, err := self.repoFoldersOf(args.RepoId)
	if err != nil {
		return nil, err
	}
	status, err := client.PrefixRulesHeld(ctx, args.RepoId)
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	folders := &RepoFolders{
		RepoId: args.RepoId, State: RepoFoldersFree, At: status.NewestAt, Admin: aclPrefixMayFile(state, args.RepoId, sidecarId), OthersWrite: true,
		Rules: []*RepoFolderRule{}, People: []*RepoFolderPerson{}, Branches: []*RepoFolderBranch{}, Breaches: []*RepoFolderBreach{}, Changes: []*RepoFolderChange{},
		Full: !DefaultAclPrefixSettings().SetFits(len(repo.GetPrefixRules())),
	}
	view := &repoFoldersView{
		running: self, state: state, acl: acl, repo: repo, repoId: args.RepoId, sidecarId: sidecarId, memberId: state.memberIdOf(sidecarId),
		names: self.teamProjectNames(ctx), atoms: self.repoFolderAtoms(),
	}
	view.open()
	folders.KnowsPeople = folders.Admin
	switch {
	case status.Unread != nil && status.Unread.State == AclPrefixSetNewer:
		folders.State = RepoFoldersUpdate
	case status.Unread != nil:
		folders.State = RepoFoldersWaiting
	case status.InForce != nil && !AclPrefixSetFree(status.InForce.asFiled()):
		folders.State, folders.OthersWrite = RepoFoldersHeld, status.InForce.OthersWrite
		folders.Rules = view.rules(status.InForce)
	}
	if status.Unread == nil {
		folders.People = view.people(status.InForce, folders.Admin)
		if folders.Admin {
			folders.Choices = view.choices()
		}
		if folders.State == RepoFoldersHeld {
			if folders.Roles, err = self.repoFolderRoles(ctx, client, args.RepoId); err != nil {
				return nil, err
			}
		}
	}
	if setup, err := self.GitHostSetup(); err == nil {
		_, err = setup.member(gitHostActName)
		folders.CanMakeRepo = err == nil
	}
	for i := len(status.Sets) - 1; 0 <= i; i -= 1 {
		folders.Changes = append(folders.Changes, view.change(status.Sets[i], status.InForce))
	}
	if err := view.breaches(client, folders); err != nil {
		return nil, err
	}
	if err := view.branches(ctx, client, folders, args.Branches && folders.At != 0); err != nil {
		return nil, err
	}
	return folders, nil
}

// Whether the rules that name a role are behind the role's people, and whether this device can file them anew or someone has to be
// asked.
func (self *Sidecar) repoFolderRoles(ctx context.Context, client *EvsClient, repoId Id) (string, error) {
	standing, err := self.PrefixRolesState(ctx, client, repoId)
	switch {
	case err != nil:
		return "", err
	case !standing.Changed:
		return "", nil
	case !standing.MayFile:
		return RepoFolderRolesElsewhere, nil
	case standing.Asks:
		return RepoFolderRolesAsk, nil
	}
	return RepoFolderRolesSoon, nil
}

// The name of a group's or a tag's atom as a person says it: the network's own role of it, or its own name.
func (self *Sidecar) repoFolderAtoms() map[Id]string {
	atoms, roles := map[Id]string{}, map[string]string{}
	if view := self.factsView(); view != nil {
		for _, role := range view.roles {
			if role.Kind == TeamAccessRoleOwn {
				roles[role.Group], roles[role.Tag] = role.Name, role.Name
			}
		}
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return atoms
	}
	local := follower.AclLocal()
	if local == nil {
		return atoms
	}
	for _, name := range local.Names {
		if kind, text, found := strings.Cut(name.Text, ":"); found && (kind == "group" || kind == "tag") {
			atoms[name.Id] = cmp.Or(roles[name.Text], text)
		}
	}
	return atoms
}

// What one read is made of.
type repoFoldersView struct {
	running   *Sidecar
	state     *ConfigState
	acl       *AclState
	repo      *protocol.AclRepo
	repoId    Id
	sidecarId Id
	// this device's member, zero for none
	memberId Id
	names    *teamProjectNames
	atoms    map[Id]string

	// the standing sidecars that read and that write the repo, and each member's own standing devices with their agents'
	// enclaves
	readers map[Id]bool
	writers map[Id]bool
	devices map[Id][]*bridge.SidecarRow
}

// Works out who reads and writes the repository now, and each person's devices.
func (self *repoFoldersView) open() {
	now := clockOrReal(self.running.clock).Now()
	self.readers, self.writers, self.devices = map[Id]bool{}, map[Id]bool{}, map[Id][]*bridge.SidecarRow{}
	for _, sidecarId := range self.acl.RepoReaders(self.repoId, now) {
		self.readers[sidecarId] = true
	}
	for _, sidecarId := range self.acl.RepoWriters(self.repoId, now) {
		self.writers[sidecarId] = true
	}
	for _, sidecarId := range self.state.SidecarIds() {
		row := self.state.SidecarRow(sidecarId)
		if row == nil || row.GetRevokedAt() != 0 {
			continue
		}
		if memberId, err := IdFromBytes(aclPrefixRowMember(row)); err == nil {
			self.devices[memberId] = append(self.devices[memberId], row)
		}
	}
}

// The id of the device in a row of the log.
func repoFolderRowId(row *bridge.SidecarRow) Id {
	sidecarId, _ := IdFromBytes(row.GetSidecarId())
	return sidecarId
}

// Whether a person has a device that may change the repo's rules.
func (self *repoFoldersView) changesRules(memberId Id) bool {
	return slices.ContainsFunc(self.devices[memberId], func(row *bridge.SidecarRow) bool {
		return aclPrefixMayFile(self.state, self.repoId, repoFolderRowId(row))
	})
}

var repoFolderBuiltInRoles = map[protocol.AclAutogroup]string{
	protocol.AclAutogroup_ACL_AUTOGROUP_OWNER:   "owner",
	protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN:   "admin",
	protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR: "auditor",
}

var repoFolderAutogroupKinds = map[protocol.AclAutogroup]string{
	protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR:   RepoFolderWhoEveryone,
	protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER:    RepoFolderWhoPeople,
	protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED:    RepoFolderWhoServers,
	protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL: RepoFolderWhoTemporary,
}

// Names a rule's subject as a person reads it: a role, a group of devices, a person or a device.
func (self *repoFoldersView) who(subject Id) RepoFolderWho {
	who := RepoFolderWho{Subject: subject}
	if autogroup, ok := aclAtomAutogroup(subject); ok {
		if role := repoFolderBuiltInRoles[autogroup]; role != "" {
			people, _ := aclPrefixRolePeople(self.state, self.acl, subject[:])
			who.Kind, who.Role, who.People = RepoFolderWhoRole, role, len(people)
			who.ChangesRules = slices.ContainsFunc(people, self.changesRules)
			return who
		}
		who.Kind = cmp.Or(repoFolderAutogroupKinds[autogroup], RepoFolderWhoDevice)
		who.Gone = repoFolderAutogroupKinds[autogroup] == ""
		return who
	}
	if row := self.state.SidecarRow(subject); row != nil {
		who.Kind, who.Name, who.Gone = RepoFolderWhoDevice, self.names.devices[subject], row.GetRevokedAt() != 0
		who.Own, who.ChangesRules = subject == self.sidecarId, aclPrefixMayFile(self.state, self.repoId, subject)
		return who
	}
	if self.state.Member(subject) != nil || self.names.members[subject] != "" {
		who.Kind, who.Name, who.Gone = RepoFolderWhoPerson, self.names.members[subject], self.state.Member(subject) == nil
		who.Own, who.ChangesRules = subject == self.memberId && subject != (Id{}), self.changesRules(subject)
		return who
	}
	who.Name = self.atoms[subject]
	if people, isRole := aclPrefixRolePeople(self.state, self.acl, subject[:]); isRole && !aclPrefixSubjectNamesSomeone(self.state, self.acl, subject[:]) {
		who.Kind, who.People, who.ChangesRules = RepoFolderWhoRole, len(people), slices.ContainsFunc(people, self.changesRules)
		return who
	}
	who.Kind = RepoFolderWhoTag
	who.Devices = len(self.tagged(subject))
	who.Gone = who.Name == "" && who.Devices == 0
	return who
}

// The standing sidecars that carry a tag.
func (self *repoFoldersView) tagged(tagId Id) []Id {
	tagged := []Id{}
	for _, sidecarId := range self.state.SidecarIds() {
		row := self.state.SidecarRow(sidecarId)
		if row != nil && row.GetRevokedAt() == 0 && slices.ContainsFunc(row.GetTagIds(), func(held []byte) bool { return bytes.Equal(held, tagId[:]) }) {
			tagged = append(tagged, sidecarId)
		}
	}
	return tagged
}

// A path's names as one text, and whether an app can show it: every name is text.
func repoFolderText(path [][]byte) (string, bool) {
	names := make([]string, 0, len(path))
	for _, name := range path {
		if !utf8.Valid(name) {
			return "", false
		}
		names = append(names, string(name))
	}
	return strings.Join(names, "/"), true
}

// Paths in order, those inside another left out, and whether one of them is every path. A name that is no text is shown
// with its bytes' marks.
func repoFolderPaths(paths [][][]byte) ([]string, bool) {
	texts := []string{}
	for _, path := range paths {
		if len(path) == 0 {
			return nil, true
		}
		text, ok := repoFolderText(path)
		if !ok {
			text = strings.ToValidUTF8(string(bytes.Join(path, []byte("/"))), "�")
		}
		texts = append(texts, text)
	}
	slices.Sort(texts)
	kept := []string{}
	for _, text := range texts {
		if !slices.ContainsFunc(kept, func(folder string) bool { return text == folder || strings.HasPrefix(text, folder+"/") }) {
			kept = append(kept, text)
		}
	}
	return kept, false
}

// The rules of one set, a row for each subject with the folders it names.
func (self *repoFoldersView) rules(set *AclPrefixRuleSet) []*RepoFolderRule {
	subjects, paths := []Id{}, map[Id][][][]byte{}
	set.eachPath(nil, func(_ int, subjectBytes []byte, path [][]byte, _ bool) {
		subject, err := IdFromBytes(subjectBytes)
		if err != nil {
			return
		}
		if paths[subject] == nil {
			subjects = append(subjects, subject)
		}
		paths[subject] = append(paths[subject], path)
	})
	admins := aclRepoStandingAdmins(self.repo)
	rules := []*RepoFolderRule{}
	for _, subject := range subjects {
		rule := &RepoFolderRule{RepoFolderWho: self.who(subject)}
		rule.Folders, rule.Everywhere = repoFolderPaths(paths[subject])
		if rule.Everywhere && slices.Contains(admins, subject) {
			// written in by the filer (QD-792)
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

// What the set, nil for none, gives a signer: its folders, or everywhere.
func repoFolderReach(set *AclPrefixRuleSet, row *bridge.SidecarRow) ([]string, bool) {
	if set == nil {
		return nil, true
	}
	paths := [][][]byte{}
	for _, rule := range aclPrefixNamedRules(set, row) {
		paths = append(paths, rule.GetPath())
	}
	return repoFolderPaths(paths)
}

// Each member's standing under a set of rules, sorted by name.
func (self *repoFoldersView) people(set *AclPrefixRuleSet, everyone bool) []*RepoFolderPerson {
	people := []*RepoFolderPerson{}
	for _, memberId := range self.state.MemberIds() {
		if person := self.person(set, memberId, everyone); person != nil {
			people = append(people, person)
		}
	}
	slices.SortFunc(people, func(a *RepoFolderPerson, b *RepoFolderPerson) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), a.MemberId.Cmp(b.MemberId))
	})
	return people
}

// nil for one who can't read the repo, and for one that this device's person isn't shown.
func (self *repoFoldersView) person(set *AclPrefixRuleSet, memberId Id, everyone bool) *RepoFolderPerson {
	reads, writes := false, []*bridge.SidecarRow{}
	for _, row := range self.devices[memberId] {
		sidecarId := repoFolderRowId(row)
		reads = reads || self.readers[sidecarId]
		if self.writers[sidecarId] {
			writes = append(writes, row)
		}
	}
	if !reads {
		return nil
	}
	person := &RepoFolderPerson{
		MemberId: memberId, Name: self.names.members[memberId], Own: memberId == self.memberId, Writes: RepoFolderWritesNone, Why: RepoFolderWhyReads,
	}
	// what the rules give the person themself, by no device of theirs
	asPerson := &bridge.SidecarRow{SidecarId: make([]byte, aclAtomByteCount), MemberId: memberId.Bytes()}
	why := RepoFolderWhyOthers
	if set != nil {
		if slices.ContainsFunc(set.Rules, func(rule *protocol.PrefixRule) bool { return aclPrefixNames(rule.GetSubject(), asPerson) }) {
			why = RepoFolderWhyRule
		} else if len(aclPrefixNamedRules(&AclPrefixRuleSet{Roles: set.Roles}, asPerson)) != 0 {
			why = RepoFolderWhyRole
		}
	}
	if !everyone && !person.Own && why == RepoFolderWhyOthers {
		return nil
	}
	if len(writes) == 0 {
		return person
	}
	person.Why = why
	folders, everywhere := repoFolderReach(set, asPerson)
	switch {
	case everywhere:
		person.Writes = RepoFolderWritesAll
	case len(folders) != 0:
		person.Writes, person.Folders = RepoFolderWritesSome, folders
	}
	person.DeviceDiffers = slices.ContainsFunc(writes, func(row *bridge.SidecarRow) bool {
		deviceFolders, deviceEverywhere := repoFolderReach(set, row)
		return deviceEverywhere != everywhere || !slices.Equal(deviceFolders, folders)
	})
	return person
}

// Whom a new rule can be about: whoever can write here, and the groups and roles whose people may come to.
func (self *repoFoldersView) choices() []*RepoFolderWho {
	choices := []*RepoFolderWho{}
	add := func(subject Id) {
		who := self.who(subject)
		if !who.Gone {
			choices = append(choices, &who)
		}
	}
	for _, memberId := range self.state.MemberIds() {
		if slices.ContainsFunc(self.devices[memberId], func(row *bridge.SidecarRow) bool { return self.writers[repoFolderRowId(row)] }) {
			add(memberId)
		}
	}
	add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_OWNER))
	add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN))
	add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER))
	servers, temporary := false, false
	for _, sidecarId := range self.state.SidecarIds() {
		row := self.state.SidecarRow(sidecarId)
		if row == nil || row.GetRevokedAt() != 0 || !self.writers[sidecarId] {
			continue
		}
		servers = servers || len(row.GetTagIds()) != 0 && !aclPrefixRowEnclave(row)
		temporary = temporary || len(row.GetTagIds()) == 0 && row.GetEphemeral()
		if !row.GetEphemeral() && !aclPrefixRowEnclave(row) {
			add(sidecarId)
		}
	}
	for atom := range self.atoms {
		_, isRole := aclPrefixRolePeople(self.state, self.acl, atom[:])
		if isRole || slices.ContainsFunc(self.tagged(atom), func(sidecarId Id) bool { return self.writers[sidecarId] }) {
			add(atom)
		}
	}
	if servers {
		add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED))
	}
	if temporary {
		add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL))
	}
	add(AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR))
	slices.SortFunc(choices, func(a *RepoFolderWho, b *RepoFolderWho) int { return a.Subject.Cmp(b.Subject) })
	return slices.CompactFunc(choices, func(a *RepoFolderWho, b *RepoFolderWho) bool { return a.Subject == b.Subject })
}

// A signer's person and device by name.
func (self *repoFoldersView) signer(sidecarId Id) (string, string) {
	memberId, _ := IdFromBytes(aclPrefixRowMember(self.state.SidecarRow(sidecarId)))
	return self.names.members[memberId], self.names.devices[sidecarId]
}

// Who signed a set of rules and when, and whether it is the one in force.
func (self *repoFoldersView) change(set *AclPrefixRuleSet, inForce *AclPrefixRuleSet) *RepoFolderChange {
	change := &RepoFolderChange{At: set.At, Now: inForce != nil && inForce.At == set.At, Unreadable: set.State != AclPrefixSetOpened}
	change.PersonName, change.DeviceName = self.signer(set.Signer)
	if kept := self.state.keptEntryAt(set.At); kept != nil {
		change.AtMillis = kept.entry.GetTimeMs()
	}
	return change
}

// Counts what was ignored for breaking the rules, newest first, and lists the latest of them.
func (self *repoFoldersView) breaches(client *EvsClient, folders *RepoFolders) error {
	units, err := client.PrefixIgnored(&self.repoId)
	if err != nil {
		return err
	}
	for i := len(units) - 1; 0 <= i; i -= 1 {
		unit := units[i]
		if unit.Kind == EvsPrefixIgnoredNames || !unit.Named {
			// its children's own units say what was done
			continue
		}
		folders.BreachCount += 1
		if repoFoldersBreachCount < folders.BreachCount {
			continue
		}
		breach := &RepoFolderBreach{PushId: unit.PushId, Path: strings.ToValidUTF8(unit.Path, "�"), Kind: string(unit.Kind), AtMillis: unit.AtMs}
		breach.PersonName, breach.DeviceName = self.signer(unit.SignerSidecarId)
		folders.Breaches = append(folders.Breaches, breach)
	}
	folders.CanPutBack = folders.BreachCount != 0 && self.writers[self.sidecarId] && !self.state.SidecarRow(self.sidecarId).GetEphemeral()
	return nil
}

// Lists the repository's branches, marking those that a push against the rules stopped.
func (self *repoFoldersView) branches(ctx context.Context, client *EvsClient, folders *RepoFolders, listed bool) error {
	stops, err := client.PrefixStopped(self.repoId)
	if err != nil {
		return err
	}
	stopped := map[Id]*EvsPrefixStop{}
	for _, stop := range stops {
		stopped[stop.RefId] = stop
	}
	add := func(refId Id, name []byte, state string) {
		branch := &RepoFolderBranch{RefId: refId, Name: strings.ToValidUTF8(string(name), "�"), State: state}
		if stop := stopped[refId]; stop != nil {
			branch.State, branch.Path = RepoFolderBranchStopped, strings.ToValidUTF8(stop.Path, "�")
			branch.PersonName, branch.DeviceName = self.signer(stop.SignerSidecarId)
			branch.CanReset = folders.Admin && evsPrefixBranchName(name)
			delete(stopped, refId)
		}
		folders.Branches = append(folders.Branches, branch)
	}
	if listed {
		status, err := client.PrefixRulesStatus(ctx, self.repoId)
		if err != nil {
			folders.BranchesUnknown = true
		} else {
			for _, ref := range status.Refs {
				again := stopped[ref.RefId] != nil && stopped[ref.RefId].Again != ""
				switch ref.Binding {
				case EvsPrefixTag:
					delete(stopped, ref.RefId)
				case EvsPrefixDeleted:
					if again {
						add(ref.RefId, ref.Name, RepoFolderBranchStopped)
					}
					delete(stopped, ref.RefId)
				case EvsPrefixBound:
					add(ref.RefId, self.branchName(ref), RepoFolderBranchHeld)
				case EvsPrefixStopped:
					add(ref.RefId, ref.Name, RepoFolderBranchStopped)
				default:
					add(ref.RefId, self.branchName(ref), RepoFolderBranchNext)
				}
			}
		}
	}
	for _, stop := range stops {
		if stopped[stop.RefId] != nil {
			if len(stop.Name) == 0 {
				// a branch whose name this device doesn't know so far: the refs' list has it
				folders.BranchesUnknown = true
				continue
			}
			add(stop.RefId, stop.Name, RepoFolderBranchStopped)
		}
	}
	return nil
}

// A file-mode repo's files are on main and have no branch to a person.
func (self *repoFoldersView) branchName(ref *EvsPrefixRef) []byte {
	if ref.Mode == protocol.EvsRefMode_EVS_REF_FILE && bytes.Equal(ref.Name, EvsMainRefName) {
		return nil
	}
	return ref.Name
}

// The folders in a folder of the repo's main branch, "" for its top, by name: what a page offers to pick from, and whether
// there are more than limit.
func (self *Sidecar) RepoFolderNames(ctx context.Context, repoId Id, path string, limit int) (names []string, more bool, err error) {
	_, _, client, _, err := self.repoFoldersOf(repoId)
	if err != nil {
		return nil, false, err
	}
	listing, err := client.Repo(repoId).List(ctx, &EvsReadArgs{Path: path})
	if err != nil {
		return nil, false, err
	}
	names = []string{}
	for _, entry := range listing.Entries {
		if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY && utf8.Valid(entry.Name) {
			names = append(names, string(entry.Name))
		}
	}
	slices.Sort(names)
	if limit < len(names) {
		return names[:limit], true, nil
	}
	return names, false, nil
}

// One change of a repo's rules.
type RepoFoldersChangeArgs struct {
	RepoId Id     `json:"repo_id"`
	Change string `json:"change"`
	// The position of the rules that the person saw (RepoFolders.At).
	At      uint64   `json:"at"`
	Subject Id       `json:"subject"`
	Folders []string `json:"folders,omitempty"`
	// The person's own act in ur or an app, never an agent's.
	Confirmed bool `json:"-"`
	// Their presence, where the log asks for it, and always in a browser.
	Check SidecarPresenceCheck `json:"-"`
}

// Files the change. The branches are bound to the new rules right after, on this device's own time. ErrAclPrefixRulesMoved
// where somebody else changed the rules since At, ErrSidecarActPending where no answer came: read again.
func (self *Sidecar) ChangeRepoFolders(ctx context.Context, args *RepoFoldersChangeArgs) error {
	if args == nil || !args.Confirmed {
		return ErrDirectoryPersonOnly
	}
	if err := directoryPersonCall(ctx); err != nil {
		return err
	}
	state, repo, client, sidecarId, err := self.repoFoldersOf(args.RepoId)
	if err != nil {
		return err
	}
	if !aclPrefixMayFile(state, args.RepoId, sidecarId) {
		return ErrRepoFoldersAdmin
	}
	if !DefaultAclPrefixSettings().SetFits(len(repo.GetPrefixRules())) {
		return ErrRepoFoldersFull
	}
	if args.Change == RepoFoldersSave || args.Change == RepoFoldersRemove {
		acl, err := state.Acl()
		if err != nil {
			return err
		}
		if args.Change == RepoFoldersSave && !aclPrefixSubjectNamesSomeone(state, acl, args.Subject[:]) {
			if _, isRole := aclPrefixRolePeople(state, acl, args.Subject[:]); !isRole {
				return ErrRepoFoldersNobody
			}
		}
	}
	request := &AclPrefixRulesRequest{RepoId: args.RepoId, Subject: args.Subject, SawAt: &args.At}
	switch args.Change {
	case RepoFoldersSave:
		request.Change = AclPrefixRulesLimit
		for _, folder := range args.Folders {
			names, err := repoFolderPath(folder)
			if err != nil {
				return err
			}
			request.Paths = append(request.Paths, names)
		}
		if len(request.Paths) == 0 || args.Subject == (Id{}) {
			return ErrRepoFoldersNobody
		}
	case RepoFoldersRemove:
		request.Change = AclPrefixRulesFree
	case RepoFoldersLift:
		request.Change = AclPrefixRulesLift
	case RepoFoldersOthersOn, RepoFoldersOthersOff:
		request.Change, request.OthersWrite = AclPrefixRulesOthers, args.Change == RepoFoldersOthersOn
	case RepoFoldersRoles:
		request.Change = AclPrefixRulesRoles
	default:
		return fmt.Errorf("%w: no such change", ErrAclPrefixSetInvalid)
	}
	filing, err := self.filePrefixRules(ctx, client, request, SidecarActConfirmed, args.Check)
	var ruleErr *AclPrefixRuleError
	switch {
	case err == nil:
	case errors.Is(err, ErrAclPrefixRulesSame):
		// another device was faster
		return nil
	case errors.As(err, &ruleErr) && ruleErr.Detail == AclPrefixDetailUpdate:
		return fmt.Errorf("%w: %w", ErrRepoFoldersUpdate, err)
	case errors.As(err, &ruleErr):
		return fmt.Errorf("%w: %w", ErrRepoFoldersWaiting, err)
	case errors.Is(err, ErrAclPrefixSetInvalid):
		// whom and which folders it names was checked before
		return fmt.Errorf("%w: %w", ErrRepoFoldersTooMany, err)
	default:
		return err
	}
	self.bindPrefixRules(client, args.RepoId, filing.Filed.Pin.GetVersion())
	return nil
}

// A folder's raw names: design/logos. The repo's top is none.
func repoFolderPath(folder string) ([][]byte, error) {
	names := [][]byte{}
	for _, name := range strings.Split(strings.Trim(folder, "/"), "/") {
		if err := checkEvsPathName([]byte(name)); err != nil || name == "." || name == ".." {
			// a rule names the folder itself: nothing resolves "..", so such a rule would give a folder that can't be
			return nil, fmt.Errorf("%w: no name of a folder", ErrAclPrefixSetInvalid)
		}
		names = append(names, []byte(name))
	}
	return names, nil
}

// What PutBackRepoFolders did, by file.
type RepoFoldersPutBack struct {
	Count int `json:"count"`
	// not put back: this device may not change files there, somebody works on them, or their content is gone
	Left int `json:"left"`
}

// Writes the files back that somebody changed against the rules, on the person's word.
func (self *Sidecar) PutBackRepoFolders(ctx context.Context, repoId Id, confirmed bool) (*RepoFoldersPutBack, error) {
	client, err := self.repoFoldersAct(ctx, repoId, confirmed)
	if err != nil {
		return nil, err
	}
	result, err := client.RepairPrefix(ctx, &EvsPrefixRepairArgs{RepoId: repoId, ByHand: true})
	if errors.Is(err, ErrEvsPrefixRepairOff) {
		return nil, fmt.Errorf("%w: %w", ErrRepoFoldersNotAllowed, err)
	}
	if err != nil {
		return nil, err
	}
	units, err := client.PrefixIgnored(&repoId)
	if err != nil {
		return nil, err
	}
	left := map[evsPrefixRepairPath]bool{}
	for _, unit := range units {
		if unit.Kind != EvsPrefixIgnoredNames && unit.Named {
			left[evsPrefixRepairPath{refId: unit.RefId, path: unit.Path}] = true
		}
	}
	return &RepoFoldersPutBack{Count: result.PushCount, Left: len(left)}, nil
}

// Sets a branch back that a push against the rules stopped (evs_git_reset.go), on the person's word.
func (self *Sidecar) ResetRepoBranch(ctx context.Context, repoId Id, refId Id, confirmed bool) (*EvsGitResetResult, error) {
	client, err := self.repoFoldersAct(ctx, repoId, confirmed)
	if err != nil {
		return nil, err
	}
	if state, err := self.verifiedConfigState(); err != nil {
		return nil, err
	} else if identity := self.Identity(); identity == nil || !directoryRepoAdminIn(state, repoId, identity.SidecarId, state.n) {
		return nil, ErrRepoFoldersAdmin
	}
	name, err := client.Repo(repoId).prefixRefName(ctx, refId)
	if err != nil {
		return nil, err
	}
	result, err := client.Repo(repoId).ResetStoppedBranch(ctx, name)
	if errors.Is(err, ErrEvsGitNotStopped) {
		// somebody else did it
		return &EvsGitResetResult{}, nil
	}
	return result, err
}

// The repository's evs client for an act on its folder rules, which only a person who confirmed it may make.
func (self *Sidecar) repoFoldersAct(ctx context.Context, repoId Id, confirmed bool) (*EvsClient, error) {
	if !confirmed {
		return nil, ErrDirectoryPersonOnly
	}
	if err := directoryPersonCall(ctx); err != nil {
		return nil, err
	}
	_, _, client, _, err := self.repoFoldersOf(repoId)
	return client, err
}
